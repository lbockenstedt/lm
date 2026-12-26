"""Access-control, tenant-scoping, and subnet-filter helpers for the Hub API.

These were previously nested closures defined late inside ``api.create_app()``
(``_session_user``, ``_is_admin``, ``_has_cs_access``, ``_check_tenant_access``,
``_resolve_tenant``, ``_effective_tenant*``, ``_filter_session*``,
``get_netbox_spoke``, ``get_tenant_scoping``) plus the shared leaf helpers
``_unwrap_spoke`` and ``_filter_config``. They are gathered here as
**module-level functions taking their dependencies explicitly** (the live
``_sessions`` dict, the ``hub`` handle) so the logic is importable, testable,
and — critically — no longer lives in a 5,000-line ``create_app()`` closure where
a missing typing import in a nested-def annotation can break hub startup at
app-build time (the .117→.121 regression). With ``from __future__ import
annotations`` here, annotations are strings and never evaluated at import.

``api.create_app()`` keeps thin delegating closures (``def _session_user(req):
return access.session_user(_sessions, req)``) so the ~185 routes keep calling
the same bare names (``_is_admin(sess)``, ``_filter_session(req, data, "nac",
["ip"])``, …) with zero call-site churn. The closures capture the live
``_sessions`` module global and the ``hub`` arg; everything else flows from
``access``.

This module is a **leaf**: it imports only stdlib, ``simulations.tenant_filter``
(also a leaf), and — for type hints only, under ``TYPE_CHECKING`` —
``fastapi.Request``. It MUST NOT import ``api`` or ``main`` (that would create
a cycle, since ``api`` imports this module at top). Dependency direction is
``api → access`` only.

Audience: Hub developers.
"""

from __future__ import annotations

import time
import asyncio
import ipaddress
import logging
import os
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from simulations.tenant_filter import (filter_items_by_prefixes,
                                       filter_firewall_rules, filter_record_by_prefixes,
                                       filter_hypervisor_vms,
                                       build_alias_map, _find_list_slot,
                                       _replace_slot, extract_addrs, _nets,
                                       OWN_SOURCE_MARKER)

if TYPE_CHECKING:  # annotations only — never evaluated at runtime
    from fastapi import Request

logger = logging.getLogger("Hub")

# ── Constants ───────────────────────────────────────────────────────────────

_PREFIX_CACHE_TTL = 300  # seconds — session-prefix cache TTL (was a create_app local)
# A failed NetBox lookup is retried after this long instead of on every read.
_PREFIX_FAIL_TTL = 60

# Per-module enable map for server-side subnet filtering. Modules whose data
# carries tenant IP addresses (nac, firewall, netbox, dhcp, hypervisor) default
# ON; the cs / Simulations module is scoped by tenant ID instead of subnet, so
# it defaults OFF. Admins can toggle each module in System → General. ``le``
# (Certificates) has no IP column — it attributes a cert to a tenant by resolving
# its SANs through the internal DNS A-records (see net_services._filter_le_certs) —
# so it defaults OFF (best-effort, opt-in).
_FILTER_MODULES = ("nac", "firewall", "netbox", "dhcp", "dns", "cs", "hypervisor", "nw", "le", "console", "budget")
_FILTER_DEFAULTS = {"nac": True, "firewall": True, "netbox": True,
                            "dhcp": True, "dns": False, "cs": False, "hypervisor": True,
                            "nw": True, "le": False, "console": True, "budget": True}

# Firewall endpoint → filter spec. "rules" uses the strict source/destination
# check (with OPNsense alias expansion); the field-based endpoints filter on
# their concrete-IP columns; "aliases" filters on its ``content`` (the IPs/CIDRs
# the alias expands to). "nat" now also matches on its ``source`` (the opnsense
# spoke serializes source on NAT records) so a NAT policy whose source is in
# the tenant's subnet shows even when its target/destination aren't. NAT is
# filtered with drop_no_ip=False at the call site (see filter_fw): a typical
# port forward is source=any with an alias/hostname target, so it yields no
# concrete IP and would otherwise be dropped entirely — keeping unattributable
# NAT rules restores visibility without weakening isolation for concretely
# attributed ones. "health" carries no IP and is skipped. Field sets mirror the
# client-side itemInTenantPrefixes calls (main.js ~5078-5084).
_FW_FILTER_SPEC = {
    "rules":      ("fw", None),
    "nat":        ("fields", ["source", "internal_ip", "external_ip", "destination.network"]),
    "dns":        ("fields", ["ip", "value"]),
    "interfaces": ("fields", ["ip", "ipaddr"]),
    "dhcp":       ("fields", ["ip", "address"]),
    "aliases":    ("fields", ["content"]),
    "impair":     ("fields", ["target", "targets"]),
}

# OPNsense endpoints that participate in category-based tenant attribution.
# In OPNsense only ALIASES carry a `category` config field, so the record's-own
# `category` check is meaningful only for aliases. `rules` is included so the
# firewall-rule matcher still receives `tenant_category` and can attribute a
# rule that REFERENCES one of the tenant's own aliases (alias category or
# subnet overlap) — the alias categories come from the alias map
# (`build_alias_map`), not the rule record. `nat` is included for symmetry but
# NAT records carry no category, so it's a no-op there. dhcp/dns/interfaces
# don't use categories.
_FW_CATEGORY_ENDPOINTS = {"rules", "nat", "aliases"}


# Network Devices (nw) endpoint → filter spec. All nw endpoints are field-based
# (concrete-IP columns): the MAC table + ARP + interfaces views. "info" carries
# no IP list (single device summary) and is skipped. MAC/ARP are filtered with
# drop_no_ip=False (a MAC-table row with only a MAC + VLAN — no IP — should not
# be hidden; it leaks no cross-tenant IP); interfaces keep the strict default
# (an interface with no IP is still tenant-relevant only if its other fields
# match, but erring toward showing the tenant's own device interfaces is fine —
# left strict to match the firewall interfaces behavior). "devices" is the
# fleet list (no tenant IP filtering — devices are managed infra shown to all).
_NW_FILTER_SPEC = {
    "macs":      ("fields", ["ip"]),
    "arp":       ("fields", ["ip"]),
    "interfaces": ("fields", ["ip"]),
    # Fused IP/MAC list — carries an ``ip`` per endpoint; a MAC-only row (no IP)
    # leaks no cross-tenant IP, so keep it (drop_no_ip handled below like arp).
    "endpoints": ("fields", ["ip"]),
    # Per-VLAN summary: gateway_ip is the only concrete IP; drop VLANs with no
    # in-tenant IP so a non-admin doesn't see other tenants' VLAN rollups.
    "vlans":     ("fields", ["gateway_ip"]),
    # LLDP neighbour detail carries the REMOTE device's management IP, so on a
    # SHARED switch it would otherwise hand a scoped tenant the addresses (and
    # names) of another tenant's gear. Filtered like the other IP-bearing views;
    # a neighbour advertising no management IP can't be placed in a tenant and
    # is dropped (drop_no_ip default) rather than shown to everyone.
    "lldp":      ("fields", ["remote_mgmt_ip"]),
    # NetBox inventory folded into the topology map. NetBox is fleet-wide with
    # no LM tenant stamp, so IP is the only thing that places a row in a tenant;
    # a row with no IP is dropped (drop_no_ip default) rather than shown to
    # everyone — the map must not become a cross-tenant inventory leak.
    "netbox_devices": ("fields", ["ip"]),
}


# ── Leaf helpers ─────────────────────────────────────────────────────────────

def unwrap_spoke(result):
    """Unwrap a spoke round-trip envelope to its data payload.

    Spoke responses come back as ``{"payload": {"data": <actual>}, ...}``; this
    returns ``<actual>`` when the envelope is present, otherwise the raw result
    (some spokes return data without an envelope). Centralizes the one-liner
    that was previously copy-pasted across ~two dozen relay handlers. See also
    ``api._normalize_cached`` (which additionally unwraps a bare ``data`` key
    and is used for cache hits).

    NOTE: the in-tree ``api._unwrap_spoke`` was briefly infinite recursion
    (``return _unwrap_spoke(result)``) introduced by the 7bc70c6 doc pass; this
    is the correct implementation restored here. Re-exported into ``api`` as
    ``_unwrap_spoke`` so the ~26 existing call sites get the fix.

    An envelope carrying an explicit ``data: null`` is treated as NO payload
    (fall back to ``result``), not as a payload of None. ``.get("data", result)``
    only falls back when the key is ABSENT, so a spoke answering
    ``{"payload": {"data": null}}`` used to unwrap to None and propagate all the
    way out as an HTTP 200 whose body was the literal ``null`` — which the WebUI
    then dereferenced ("null is not an object"). Returning the envelope instead
    keeps any ``status``/``message`` fields visible to
    ``_spoke_payload_or_raise``.
    """
    # Look for {"payload": {"data": ...}}.
    if isinstance(result, dict):
        payload = result.get("payload")
        if isinstance(payload, dict):
            data = payload.get("data")
            # `is not None` (not truthiness): a legitimately empty payload —
            # {}, [], 0, False — is real data and must pass through.
            if data is not None:
                return data
    return result


def norm_mac(m) -> str:
    """Canonical lower-colon MAC (``aa:bb:cc:dd:ee:ff``) for dedup + payload.

    ``""`` for an absent/unknown MAC — the netbox sink tolerates a blank mac
    (it keys device matching by IP). Non-hex garbage is returned stripped lower
    so two spellings of the same MAC still dedup. Shared by the firewall and nw
    discovery syncs (and mirrored in the nw spoke's own ``_norm_mac``) so one
    canonical form flows hub → NetBox.
    """
    import re as _re
    # Normalize; treat placeholder values as no MAC.
    s = str(m or "").strip().lower()
    if not s or s in ("unknown", "none", "incomplete"):
        return ""
    # Keep only hex digits; 12 of them form a real MAC.
    hexd = _re.sub(r"[^0-9a-f]", "", s)
    if len(hexd) == 12:
        return ":".join(hexd[i:i + 2] for i in range(0, 12, 2))
    return s


def filter_config(hub) -> dict:
    """Resolved per-module subnet-filter toggles (stored overrides defaults)."""
    # Stored toggles, falling back to the defaults.
    stored = hub.state.system_state.get("subnet_filter_modules", {}) or {}
    return {m: bool(stored.get(m, _FILTER_DEFAULTS.get(m, False)))
            for m in _FILTER_MODULES}


# ── Identifier / hostname validation (defense-in-depth) ─────────────────────
# These gate user-supplied identifiers before they're stored, logged, or — for
# ``valid_hostname`` — sent to a spoke that runs ``hostname <value>`` in a shell
# (SPOKE_SET_HOSTNAME). A hostname or spoke id carrying shell metacharacters
# would be a remote command-injection vector on the spoke; a weird identifier
# (spaces, control chars, path segments) pollutes logs/state. Strict allow-lists
# keep the hub's identifier surface machine-shaped.

# A system identifier: spoke_id / agent_id / module_id / role. Alnum-first, then
# alnum + . _ -. 1–64 chars (matches the spoke ids the installers mint, e.g.
# "agent-1", "dns-spoke-1", "cs-svr-02").
_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def valid_identifier(s) -> bool:
    """True if ``s`` is a safe system identifier (spoke/agent/module/role id):
    alphanumeric start, then alphanumeric + ``.`` ``_`` ``-``, 1–64 chars."""
    return bool(s) and isinstance(s, str) and bool(_IDENT_RE.fullmatch(s))


def valid_hostname(s) -> bool:
    """True if ``s`` is a safe RFC-1123-style hostname (the value sent to a
    spoke's SPOKE_SET_HOSTNAME, which the spoke applies via a shell ``hostname``
    call — so this MUST reject shell metacharacters). Each label ≤63 chars,
    alphanumeric start/end with internal ``-`` only; total ≤253 chars; dots
    separate labels. No leading/trailing dot or dash, no underscores, no
    spaces, no shell metacharacters."""
    # Overall length and edge checks.
    if not s or not isinstance(s, str) or len(s) > 253:
        return False
    if s.startswith(("-", ".")) or s.endswith(("-", ".")):
        return False
    # Check each dot-separated label.
    labels = s.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not (label[0].isalnum() and label[-1].isalnum()):
            return False
        if not all(c.isalnum() or c == "-" for c in label):
            return False
    return True


# A human display name (module/spoke display name). Freeform-ish but NO control
# chars and NO shell metacharacters — it's stored in hub state and rendered in
# the WebUI (the WebUI escapes it on render), so the risk is storage/log
# pollution, not direct injection. Allow printable text up to 128 chars.
_BAD_DISPLAY_CHARS = set(chr(i) for i in range(0x20)) | {
    "\x7f", ";", "|", "&", "$", "`", "'", '"', "<", ">", "\\", }


def valid_display_name(s) -> bool:
    """True if ``s`` is an acceptable display name: non-empty, ≤128 chars, no
    control chars and no shell metacharacters. Most printable text passes
    (spaces, punctuation like ``(`` ``,`` ``:`` are fine)."""
    # Length check, then reject any forbidden character.
    if not s or not isinstance(s, str) or len(s) > 128:
        return False
    return not any(c in _BAD_DISPLAY_CHARS for c in s)


# ── SSRF: outbound-URL safety ─────────────────────────────────────────────────
# The hub makes a small number of hub-side outbound HTTP calls to user-supplied
# destinations (notably the Aruba Central ``cluster_url`` set via the
# /sim/api/aggregate/central write path — reachable by any cs-righted tenant
# user, NOT just admins). In ``classic`` mode the hub POSTs the Aruba
# ``client_id``/``client_secret`` to ``{cluster_url}/oauth2/token``, so a
# malicious cluster_url is both SSRF (point the hub at an internal host) and
# credential exfiltration (the creds leave to the attacker). These helpers
# confine such destinations to public HTTPS endpoints.

from urllib.parse import urlsplit  # noqa: E402

# Hostnames that are always internal regardless of resolution.
_INTERNAL_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
# Cloud metadata service hosts (per-cloud) — a request to these from the hub
# leaks the instance identity token / IAM creds. Always block.
_METADATA_HOST_SUFFIXES = (".internal", ".local")


def is_internal_ip(ip_str: str) -> bool:
    """True if ``ip_str`` parses as a loopback / private / link-local / reserved
    / unspecified / multicast IP — i.e. an address the hub must NOT be pointed
    at over a user-supplied URL (it would be SSRF to internal services)."""
    # Not an IP literal means not an internal IP.
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_unspecified or ip.is_multicast
    )


def _looks_internal_hostname(host: str) -> bool:
    """True if the hostname is a known internal name or ends in .internal / .local."""
    # Exact internal names, then internal suffixes.
    host = (host or "").lower()
    if host in _INTERNAL_HOSTNAMES:
        return True
    if host.endswith(_METADATA_HOST_SUFFIXES):
        return True
    return False


def safe_external_url(s, *, require_https: bool = True) -> bool:
    """True if ``s`` is an http(s) URL whose host is NOT an internal IP literal
    or an internal-looking hostname. Pure string check (no DNS) so it is cheap
    to run on every save and importable into tests.

    ``require_https`` (default) confines hub-side outbound calls to TLS. The
    Aruba Central token exchange carries ``client_id``/``client_secret``, so
    plaintext is never acceptable for that path. Pass ``require_https=False``
    only for paths that genuinely allow plain http.

    This is the FIRST gate (rejects obvious internal destinations at save time).
    Pair with ``host_resolves_external`` for a DNS-resolution pass that blocks
    DNS-rebinding to an internal IP at the moment of save.
    """
    # Parse the URL; anything unparsable is unsafe.
    if not s or not isinstance(s, str):
        return False
    try:
        parts = urlsplit(s.strip())
    except Exception:
        return False
    # Scheme must be http(s), and https when required.
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    if require_https and scheme != "https":
        return False
    # Host must be present and not look internal.
    host = parts.hostname  # lowercased, port stripped, brackets removed
    if not host:
        return False
    if _looks_internal_hostname(host):
        return False
    # IP literal host (v4 or v6)? Reject if it's an internal range.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_internal_ip(host):
            return False
    return True


def safe_spoke_dial_url(s, *, require_https: bool = True) -> bool:
    """True if ``s`` is an http(s) URL that a SPOKE may dial.

    Unlike ``safe_external_url`` — the SSRF gate for URLs the HUB fetches —
    internal hostnames and private/loopback IP literals are ALLOWED here: the
    destination sits inside the operator's network next to the spoke (a lab
    Zabbix / NetBox / Graylog on RFC1918 or a ``*.internal`` name is the
    normal case), and the hub itself never calls the URL — it only stores it
    and pushes it to the spoke. Link-local and unspecified addresses are still
    refused: cloud-metadata / unusable destinations even from a spoke. Pure
    string check (no DNS), like ``safe_external_url``.
    """
    # Parse the URL; anything unparsable is unsafe.
    if not s or not isinstance(s, str):
        return False
    try:
        parts = urlsplit(s.strip())
    except Exception:
        return False
    # Scheme must be http(s), and https when required.
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    if require_https and scheme != "https":
        return False
    # Host must be present; internal names are fine for spoke-dialed URLs,
    # metadata / unspecified IP literals are not.
    host = parts.hostname
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True  # hostname — internal names allowed, the spoke dials it
    return not (ip.is_link_local or ip.is_unspecified)


def host_resolves_external(host: str) -> bool:
    """DNS-resolve ``host`` and return True only if EVERY resolved address is
    external (non-internal). A hostname that resolves to even one internal IP
    is rejected — this blocks DNS-rebinding where an attacker's DNS returns a
    public IP at save time and an internal IP (169.254.169.254, 127.0.0.1, …)
    by the time the hub makes the request. No-resolve / NXDOMAIN → True (the
    outbound call will fail anyway; the string check already gated the obvious
    cases; we don't want to add a hard DNS dependency to the save path)."""
    if not host:
        return True
    import socket
    # Resolve the host to its set of addresses.
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return True  # unresolvable — let the outbound call fail naturally
    addrs = {i[4][0] for i in infos}
    if not addrs:
        return True
    return not any(is_internal_ip(a) for a in addrs)


# ── Spoke / tenant scoping ────────────────────────────────────────────────────

def get_netbox_spoke(hub):
    """The connected IPAM (NetBox) spoke id, or None."""
    return hub.get_spoke_by_type("ipam")


def get_tenant_scoping(hub, tenant_id: str = None) -> dict:
    """Return the scoping config for a tenant (or the active one)."""
    try:
        # Tenant id (or the active one) and its config.
        tid = tenant_id or hub.state.system_state.get("active_tenant", "default") or "default"
        cfg = hub.state.get_tenant(tid) or {}
        return {
            "netbox_tenant_slug": cfg.get("netbox_tenant_slug", ""),
            "proxmox_tag":        cfg.get("proxmox_tag", ""),
            "ldap_base_dn":       cfg.get("ldap_base_dn", ""),
            "tenant_id":          tid,
        }
    # Any failure: return empty scoping for the default tenant.
    except Exception:
        return {"netbox_tenant_slug": "", "proxmox_tag": "", "ldap_base_dn": "", "tenant_id": "default"}


# ── NetBox tenant GROUPS ─────────────────────────────────────────────────────
# A NetBox tenant group is surfaced as its own selectable hub "tenant" keyed
# ``group:<group-slug>`` and flagged ``is_tenant_group``. Selecting it must show
# the UNION of its member tenants — so instead of a tenant slug we send NetBox's
# own ``?tenant_group=<slug>`` filter, which unions the group AND its sub-groups
# server-side (it is tree-aware). ``member_tenant_slugs`` is the same union
# materialised by the spoke; the hub uses it only to authorise writes and to
# scope non-NetBox systems, never as the read filter.

TENANT_GROUP_PREFIX = "group:"


def netbox_tenant_scope(hub, tenant_id: str = None) -> dict:
    """Resolve a hub tenant id to the NetBox query scope for the spoke.

    Returns ``{tenant, tenant_group, slugs, is_group, tenant_id, key}``. A plain
    tenant yields ``tenant=<slug>``; a group yields ``tenant_group=<slug>`` with
    ``tenant=None`` (see the note above on why the group filter is preferred
    over expanding to a slug list — NetBox rejects the whole query if any one
    slug is unknown, and a list can't express nested sub-groups). ``key`` is a
    stable cache-scope signature that can never collide between the two forms.
    A group record with no usable group slug degrades to the unscoped plain
    result rather than raising."""
    # Scoping plus the tenant record.
    scoping = get_tenant_scoping(hub, tenant_id)
    tid = scoping.get("tenant_id")
    try:
        record = hub.state.get_tenant(tid) or {}
    except Exception:  # noqa: BLE001
        record = {}

    # Tenant group: scope by the group slug, with member slugs for writes.
    if record.get("is_tenant_group"):
        group_slug = str(record.get("netbox_tenant_group_slug") or "").strip()
        if not group_slug and str(tid or "").startswith(TENANT_GROUP_PREFIX):
            group_slug = str(tid)[len(TENANT_GROUP_PREFIX):].strip()
        if group_slug:
            slugs = sorted({
                s for s in (str(x).strip() for x in (record.get("member_tenant_slugs") or [])
                            if x is not None)
                if s
            })
            return {"tenant": None, "tenant_group": group_slug, "slugs": slugs,
                    "is_group": True, "tenant_id": tid,
                    "key": TENANT_GROUP_PREFIX + group_slug}

    # Plain tenant: scope by its NetBox slug.
    tenant = scoping.get("netbox_tenant_slug") or None
    if not tenant and tid == ADMIN_TENANT_ID:
        # The built-in Admin tenant (id "default") doubles as the unscoped/
        # all-tenants sentinel, so it has no ``netbox_tenant_slug`` configured
        # out of the box — but it is also a REAL NetBox tenant (literally
        # slugged "default"). Without this fallback, every reader of this
        # scope (NetBox list GETs, ``fetch_tenant_prefixes`` and therefore
        # ``attribute_by_prefix``) resolves Admin to "no tenant filter"
        # instead of "the default tenant", so records the write path already
        # stamps "default" onto (see ``_enforce_body_tenant``) never come
        # back when Admin is the selected tenant. Mirrors that same fallback.
        tenant = ADMIN_TENANT_ID
    return {"tenant": tenant, "tenant_group": None,
            "slugs": [tenant] if tenant else [], "is_group": False,
            "tenant_id": tid, "key": tenant or "_all_"}


def all_tenant_ids(hub) -> list:
    """Every configured hub tenant id (plain tenants and tenant groups).
    Used by the hub data cache feeds to enumerate the scopes to keep warm."""
    try:
        return [str(k) for k in (hub.state.tenant_state.get("tenants") or {})]
    except Exception:  # noqa: BLE001
        return []


def tenant_netbox_slugs(hub, tenant_id: str = None) -> list:
    """Every concrete NetBox tenant slug a hub tenant id covers.

    One slug for a plain tenant, the whole membership for a group. Used by the
    write guards, which must resolve a group to real tenants (you cannot create
    an object *into* a group)."""
    return netbox_tenant_scope(hub, tenant_id)["slugs"]


# ── Directory (LDAP) per-tenant identity — TENANT == OU, 1:1 ─────────────────
# The tenant slug IS the directory OU (``ou=<slug>,<base_dn>``). The SAME slug
# identifies the tenant across LDAP ↔ NetBox ↔ LM, and it is matched
# CASE-INSENSITIVELY everywhere (OU "LRB" == NetBox tenant "LRB" == LM tenant
# "lrb"). CANONICAL STORED FORM = **lower-case**: the directory server lower-cases
# the OU RDN (``ou=lrb,<base>``), so the hub sends a lower-cased slug and the
# cross-tenant guard compares case-insensitively — provisioning is idempotent
# (never both "LRB" and "lrb") and case can neither bypass the guard nor cause a
# spurious mismatch.

def ldap_tenant_slug(hub, tenant_id: str) -> str:
    """Canonical (lower-case) directory OU slug for an LM tenant.

    One source of truth shared by OU provisioning (``LDAP_PROVISION_TENANT_OU``)
    and the Directory routes, so a route always targets the OU that was
    provisioned. Prefers the tenant's ``netbox_tenant_slug`` (keeps NetBox +
    directory aligned), then a stored ``slug``, else the tenant_id itself — then
    LOWER-CASES it to match the server's canonical OU RDN (``ou=lrb,<base>``).
    Callers compare with :func:`tenant_slug_matches` (case-insensitive)."""
    # Look up the tenant config and pick the slug source. The id is looked up
    # as given: stripped, a legacy " ACME " would get its twin "ACME"'s OU.
    tid = raw_tenant_id(tenant_id)
    if not tid:
        return ""
    try:
        cfg = hub.state.get_tenant(tid) or {}
    except Exception:  # noqa: BLE001
        cfg = {}
    return str(cfg.get("netbox_tenant_slug") or cfg.get("slug") or tid).strip().lower()


def tenant_slug_matches(a, b) -> bool:
    """Case-insensitive tenant/OU identity comparison ("LRB" == "lrb" == "Lrb").

    The single normalization used everywhere a tenant is matched across LDAP ↔
    NetBox ↔ LM — never a case-sensitive ``==`` (case must not be usable to
    bypass a guard or to mismatch two names for the same tenant). Goes through
    _norm_tenant_id, so it fails closed as same_tenant does for two stored
    tenants that differ only by case or surrounding spaces."""
    return _norm_tenant_id(a or "") == _norm_tenant_id(b or "")


def resolve_module_tenant(is_admin_flag, acting_tenants, requested, label="module"):
    """Decide which LM tenant a per-tenant-spoke module request acts on AND
    enforce the cross-tenant boundary. Pure (no hub / no HTTP) so it is
    unit-testable. Generalized from the Directory module's original
    ``resolve_directory_tenant`` (kept below as a thin wrapper for backward
    compat) — any module that can have ONE spoke per tenant (directory, nac,
    dns, dhcp, certificates, ...) resolves its acting tenant the same way, so
    this is the one place that logic lives.

    Returns ``(tenant_id, status, detail)``: on success ``(tenant_id, None,
    None)``; on failure ``(None, http_status, message)``. All tenant matching is
    CASE-INSENSITIVE (:func:`tenant_slug_matches`) so case can neither bypass the
    guard nor produce a spurious mismatch.

    * Global admin — may act on any ``requested`` tenant, but must name one.
    * Everyone else (tenant-admin / module viewer) — may act ONLY on a tenant
      in ``acting_tenants``. A ``requested`` outside that set (in ANY case) is
      rejected 403 (the cross-tenant guard). With no ``requested`` and exactly
      one owned tenant, that tenant is used; with several, a 400 asks the caller
      to select one; with none, 403. The returned tenant_id is the caller's OWN
      stored form (canonical case), never the client-supplied casing.

    ``label`` customizes the human-facing error messages only (e.g. "NAC",
    "DNS") — it never affects the resolution logic."""
    # Normalize the requested tenant; the caller's own tenants stay as stored
    # (blanks dropped), so a legacy tenant spelt with surrounding spaces is
    # told apart from its stripped twin as tenant_slug_matches tells them apart.
    req = str(requested or "").strip()
    acting = [str(t) for t in (acting_tenants or []) if str(t).strip()]
    # Global admin: any tenant, but one must be named.
    if is_admin_flag:
        if not req:
            return None, 400, f"Select a tenant to manage its {label}"
        return req, None, None
    # Others: a requested tenant must be one of their own.
    if req:
        for t in acting:
            if tenant_slug_matches(t, req):
                return t, None, None  # own stored case wins over client casing
        return None, 403, f"You may only manage your own tenant's {label}"
    # Nothing requested: use the only owned tenant, or ask/deny.
    if len(acting) == 1:
        return acting[0], None, None
    if not acting:
        return None, 403, "No tenant is assigned to your account"
    return None, 400, "Select one of your tenants"


def resolve_directory_tenant(is_admin_flag, acting_tenants, requested):
    """Directory-module wrapper over :func:`resolve_module_tenant` — kept for
    backward compat with existing call sites/imports. See that function for
    the actual logic; this only fixes ``label="directory"``."""
    return resolve_module_tenant(is_admin_flag, acting_tenants, requested, label="directory")


# ── Session / auth helpers ───────────────────────────────────────────────────

# Idle timeout: a session with no activity for this long is treated as expired
# even if its absolute 8h TTL hasn't elapsed. Driven by the ``last_seen`` stamp
# the access-control middleware bumps per request. 0 disables the idle cap.
# Runtime-overridable via ``set_session_idle_timeout`` (the hub applies
# ``global_config.session_idle_timeout_minutes`` at startup + on change); the env
# var is only the fallback default (60 minutes).
_SESSION_IDLE_TIMEOUT_S = float(os.environ.get("LM_SESSION_IDLE_TIMEOUT_S", "3600"))
# A live session legitimately changes source IP: a corporate egress proxy or a
# CGNAT pool hands consecutive requests to different nodes (so two addresses can
# be active at the very same instant, which no timing window can tell apart from
# theft), and DHCP leases roll. Those addresses share a subnet, so a move INSIDE
# the bound address's subnet is the same client — re-bind rather than score it as
# a stolen cookie. A move ACROSS subnets is still the deterministic hijack close.
def _bind_prefix(env_var: str, default: int, floor: int, width: int) -> int:
    """Read a bind-prefix override, falling back to the secure default.

    A malformed or out-of-range value must never take the hub down at import
    time, nor silently widen the bind to something meaningless (``/0`` would
    make every address in the family equivalent and disable the control).
    """
    # Unset means the default; otherwise it must be an in-range integer.
    raw = os.environ.get(env_var)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        logger.warning("%s=%r is not an integer — using /%s.", env_var, raw, default)
        return default
    if not (floor <= value <= width):
        logger.warning("%s=%s is outside /%s../%s — using /%s.",
                       env_var, value, floor, width, default)
        return default
    return value


_IP_BIND_PREFIX4 = _bind_prefix("LM_SESSION_IP_BIND_PREFIX4", 24, 8, 32)
_IP_BIND_PREFIX6 = _bind_prefix("LM_SESSION_IP_BIND_PREFIX6", 64, 32, 128)


def _norm_bind_addr(value):
    """Parse ``value``, unwrapping IPv4-mapped IPv6 (``::ffff:a.b.c.d``) to the
    embedded IPv4 address. Without this, two unrelated IPv4 clients both
    rendered as mapped IPv6 would share a ``/64`` and be treated as the same
    client — which would defeat the bind entirely. Returns None if unparseable.
    """
    # Parse, then unwrap IPv4-mapped IPv6.
    try:
        addr = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


# Egress networks (e.g. a Zscaler range) whose addresses are all one operator:
# a proxy/SWG hands successive requests to nodes in DIFFERENT /24s of the same
# range (170.85.9.11 → 170.85.13.12), which the /24 rule scores as a hijack.
# Sources: LM_SESSION_IP_BIND_NETWORKS (comma-separated CIDRs) plus a provider
# hook (the hub registers its trusted list). Anything broader than the floor is
# ignored so a typo like 0.0.0.0/0 cannot disable the bind.
_BIND_NET_MIN_PREFIX4 = 12
_BIND_NET_MIN_PREFIX6 = 32
_bind_networks_provider = None


def set_bind_networks_provider(fn) -> None:
    """Register a callable returning extra CIDR strings treated as one client."""
    global _bind_networks_provider
    _bind_networks_provider = fn


def _bind_networks() -> list:
    """Extra egress networks (env + provider) that count as one client; overly broad ones are
    dropped.
    """
    # CIDRs from the env, plus the registered provider's list.
    raw = [c for c in os.environ.get("LM_SESSION_IP_BIND_NETWORKS", "").split(",") if c.strip()]
    try:
        if _bind_networks_provider is not None:
            raw.extend(_bind_networks_provider() or [])
    except Exception:  # noqa: BLE001 — never break auth on a provider hiccup
        pass
    # Parse each, keeping only networks at least as narrow as the floor.
    nets = []
    for c in raw:
        try:
            n = ipaddress.ip_network(str(c).strip(), strict=False)
        except ValueError:
            continue
        floor = _BIND_NET_MIN_PREFIX4 if n.version == 4 else _BIND_NET_MIN_PREFIX6
        if n.prefixlen >= floor:
            nets.append(n)
    return nets


def same_bind_subnet(a, b) -> bool:
    """True when ``a`` and ``b`` belong to the same client subnet.

    Compares at /24 (IPv4) or /64 (IPv6) by default; override with
    ``LM_SESSION_IP_BIND_PREFIX4`` / ``LM_SESSION_IP_BIND_PREFIX6``. Setting a
    prefix to its full width (32 / 128) restores strict per-address binding.
    Two addresses inside the same configured egress network
    (``LM_SESSION_IP_BIND_NETWORKS`` / trusted list) are also "same".
    Blanks, mixed families and unparseable values are never "same".
    """
    # Blanks never match; identical always does.
    if not a or not b:
        return False
    if a == b:
        return True
    # Normalize both; families must match.
    ia = _norm_bind_addr(a)
    ib = _norm_bind_addr(b)
    if ia is None or ib is None or ia.version != ib.version:
        return False
    # Same subnet at the configured prefix length?
    plen = _IP_BIND_PREFIX4 if ia.version == 4 else _IP_BIND_PREFIX6
    try:
        if ib in ipaddress.ip_network(f"{ia}/{plen}", strict=False):
            return True
    except ValueError:
        return False
    # Otherwise, both inside one configured egress network.
    return any(ia in n and ib in n for n in _bind_networks())


def set_session_idle_timeout(seconds) -> None:
    """Set the idle-timeout window (seconds) at runtime. ``None``/invalid → no
    change; ``0`` disables the idle cap. Called by the hub from
    ``global_config.session_idle_timeout_minutes`` so a WebUI change takes effect
    without a restart."""
    global _SESSION_IDLE_TIMEOUT_S
    # Ignore None; clamp to >= 0 and ignore junk.
    if seconds is None:
        return
    try:
        _SESSION_IDLE_TIMEOUT_S = max(0.0, float(seconds))
    except (TypeError, ValueError):
        pass


def get_session_idle_timeout() -> float:
    """Current idle-timeout window in seconds (0 = disabled)."""
    return _SESSION_IDLE_TIMEOUT_S


# Pluggable trusted-proxy-aware client-IP resolver. The hub sets this at import
# time to ``api._client_ip`` (which honours LM_TRUSTED_PROXIES / ignores
# spoofable XFF from untrusted peers). Kept as a hook so the single source of
# truth for "what IP is this request really from" lives in one place while the
# session-layer bind (below) can still be enforced here — the universal funnel
# every route (and WebSocket handler) passes through.
_client_ip_resolver = None


def set_client_ip_resolver(fn) -> None:
    """Register the trusted-proxy-aware client-IP resolver (see above)."""
    global _client_ip_resolver
    _client_ip_resolver = fn


def _resolve_client_ip(request) -> Optional[str]:
    """Client IP via the registered resolver, falling back to the socket peer."""
    try:
        # Prefer the trusted-proxy-aware resolver.
        if _client_ip_resolver is not None:
            return _client_ip_resolver(request)
    except Exception:  # noqa: BLE001 — never break auth on a resolver hiccup
        pass
    # Fall back to the raw socket peer.
    try:
        return request.client.host if request.client else None
    except Exception:  # noqa: BLE001
        return None


def session_user(sessions: dict, request: "Request"):
    """Return the session dict for the current cookie, or None.

    Enforces the absolute TTL (``expires``), the idle timeout (``last_seen`` +
    ``_SESSION_IDLE_TIMEOUT_S``), and the **source-IP bind**: a session minted
    for one client IP that is presented from a different IP is a stolen/synced
    cookie (or a roamed client) and is rejected — the token is popped so the
    slot frees and the next persist drops it. The bind is the deterministic
    close of the admin session-cookie hijack (surface H); the HTTP middleware
    adds the active NSG response for admin cookies, but this backstop also
    covers non-HTTP (WebSocket) callers that bypass the middleware."""
    # Look up the cookie's session.
    token = request.cookies.get("lm_session")
    if not token:
        return None
    sess = sessions.get(token)
    # Expired by absolute TTL: drop it.
    if not sess or sess["expires"] < time.time():
        sessions.pop(token, None)
        return None
    # Idle too long: drop it.
    if _SESSION_IDLE_TIMEOUT_S > 0:
        last = sess.get("last_seen") or sess.get("created") or sess["expires"]
        if time.time() - float(last) > _SESSION_IDLE_TIMEOUT_S:
            sessions.pop(token, None)
            return None
    # Enforce the source-IP bind.
    bound = sess.get("client_ip")
    if bound:
        # Where is this request coming from?
        ip = _resolve_client_ip(request)
        if ip and ip != bound:
            if same_bind_subnet(ip, bound):
                # Benign egress change inside the client's own subnet → re-bind
                # so a proxied/roaming operator keeps their session (and their
                # WebSocket) instead of being logged out mid-use. Keep
                # ``ip_seen`` in step with the middleware's own re-bind so the
                # two paths never disagree about which addresses are live.
                sess["client_ip"] = ip
                seen = sess.setdefault("ip_seen", {})
                seen[ip] = time.time()
            # Different subnet: treat as stolen and drop the session.
            else:
                sessions.pop(token, None)
                return None
    return sess


# ── RBAC: permission groups → effective permissions ────────────────────────
# Enforced right-keys — the permissions actually checked server-side. Group
# editors and the effective-permission union operate over this set (plus the
# admin flag). Kept here so the UI, routes, and resolver agree on one list.
ENFORCED_RIGHTS = ("cs", "nw", "ipam", "le", "console", "console_write",
                   "firewall", "dns", "dhcp", "henet", "nac", "ldap", "pxmx", "reports", "edit", "budget",
                   "developer")
# Module ACCESS rights (menu + API visibility). Each gates one module's nav +
# API namespace; a user needs the right (or admin/tenant-admin, which auto-pass)
# to see/reach it. cs is included but the Simulations module keeps its own
# tenant model. ``edit`` is NOT here — it is the cross-module write tier (see
# has_edit_access), not a module.
MODULE_RIGHTS = ("cs", "nw", "ipam", "le", "console",
                 "firewall", "dns", "dhcp", "henet", "nac", "ldap", "pxmx", "reports", "budget",
                 "developer")


def resolve_effective_permissions(hub, user_record: dict) -> dict:
    """Union a user's group-derived rights with their per-user overrides.

    A user belongs to zero or more permission GROUPS (``user_record["groups"]``,
    a list of group ids into ``system_state["permission_groups"]``). Effective
    permissions = the boolean-OR of every group's ``permissions`` dict, OR'd
    with the user's own ``permissions`` dict (per-user grants are additive and
    still work for pre-RBAC users who have no groups). Admin is set if ANY
    source carries ``admin`` or ``role == "admin"``; when admin, both forms are
    normalised on so every downstream check (which honours either) agrees.

    A second tier — tenant admin (``role == "tenant_admin"``) — is set if any
    source carries it. Precedence: Global admin wins over tenant admin (a user
    who is both is a Global Admin). A tenant admin is auto-granted every module
    right (see :func:`has_module_access`) but is tenant-confined
    (``check_tenant_access``/``filter_session``), so it carries no ``admin``
    flag and ``is_admin`` stays False for the tier.

    Special case: budget_admin is a GLOBAL role (not tenant-scoped). The first
    budget_admin is the existing admin@orange-tme.com account, granted at first
    run/install. Global admins implicitly pass all budget_admin gates.
    budget_admin can approve their own requests (no recusal rule).

    Returns a fresh flat ``{right: True}`` dict suitable to drop straight into
    ``sess["user"]["permissions"]`` — so all existing middleware/frontend gates
    keep working unchanged. Never mutates the stored record."""
    # Load the permission-group store.
    user_record = user_record or {}
    groups_store = {}
    try:
        groups_store = hub.state.system_state.get("permission_groups", {}) or {}
    except Exception:  # noqa: BLE001 — hub without state (tests) → no groups
        groups_store = {}

    eff: dict = {}
    is_adm = False
    is_tadm = False
    is_budget_admin = False

    def _absorb(perms: dict):
        """OR one permissions dict into the result, noting admin / tenant-admin flags."""
        nonlocal is_adm, is_tadm, is_budget_admin
        for k, v in (perms or {}).items():
            if k == "role":
                if v == "admin":
                    is_adm = True
                elif v == "tenant_admin":
                    is_tadm = True
                continue
            if k == "admin":
                if v:
                    is_adm = True
                continue
            if k == "tenant_admin":  # flag form, symmetric with the "admin" flag
                if v:
                    is_tadm = True
                continue
            if k == "budget_admin":  # GLOBAL role, not tenant-scoped
                if v:
                    is_budget_admin = True
                continue
            if v:  # only True grants; a False in one source never revokes another
                eff[k] = True

    # Groups first, then per-user overrides (order is immaterial for an OR).
    for gid in user_record.get("groups", []) or []:
        grp = groups_store.get(gid)
        if grp:
            _absorb(grp.get("permissions", {}))
    _absorb(user_record.get("permissions", {}))

    # Apply the admin tier on top.
    if is_adm:
        eff["admin"] = True
        eff["role"] = "admin"
        # Global admins implicitly pass all budget_admin gates
        eff["budget_admin"] = True
    else:
        if is_budget_admin:
            eff["budget_admin"] = True
        if is_tadm:
            eff["role"] = "tenant_admin"
        # budget_admin is a global role but NOT a full admin
        # They can do anything in the budget module including self-approval
        # but cannot access /setup/* or other admin-only endpoints
        # When BOTH budget_admin and tenant_admin are granted, both flags
        # coexist: eff["budget_admin"]=True AND eff["role"]="tenant_admin"
        # with NO "admin" flag so is_admin() stays False.
    return eff


def groups_and_tenants_for_membership(hub, member_of) -> tuple:
    """Map a directory user's group memberships → (hub group ids, tenant ids).

    ``member_of`` is the list of directory group identifiers from the IdP —
    LDAP ``memberOf`` DNs/cns OR Entra ``groups`` claim object IDs. The
    ``ldap_group`` field on each permission group is the generic directory-group
    identifier (it holds the Entra group **object ID** for Entra-provisioned
    users and the LDAP DN for LDAP users); matches case-insensitively, exact.

    A group may ALSO carry a ``tenants`` list (granted tenant scope). Returns the
    union of every matching group's id AND the union of every matching group's
    ``tenants`` — so a single Entra group grants both RBAC permissions AND
    tenant scope. This is the source of truth for Entra-provisioned users:
    ``provision_or_sync_entra_user`` writes the derived tenant set onto the user
    record, and ``/auth/me``/``check_tenant_access`` read it live.

    Phase-2 hook: local ``/auth/login`` does not consult a directory; this is
    driven by the OIDC callback (``routes/oidc.py``)."""
    # Normalize the membership list.
    member_of = [str(m).strip().lower() for m in (member_of or []) if m]
    if not member_of:
        return [], []
    # Load the permission groups.
    try:
        groups_store = hub.state.system_state.get("permission_groups", {}) or {}
    except Exception:  # noqa: BLE001
        return [], []
    group_ids: list = []
    tenant_ids: list = []
    seen_groups: set = set()
    seen_tenants: set = set()
    # Collect matching groups and their granted tenants, in order, without duplicates.
    for gid, grp in groups_store.items():
        lg = str(grp.get("ldap_group") or "").strip().lower()
        if lg and lg in member_of and gid not in seen_groups:
            seen_groups.add(gid)
            group_ids.append(gid)
            for tid in grp.get("tenants") or []:
                t = raw_tenant_id(tid)
                if t and t not in seen_tenants:
                    seen_tenants.add(t)
                    tenant_ids.append(t)
    return group_ids, tenant_ids


def groups_for_ldap_membership(hub, member_of) -> list:
    """Map a directory user's LDAP/Entra group memberships → hub group ids.

    Thin wrapper over :func:`groups_and_tenants_for_membership` returning just
    the group ids (backward compat for callers that don't need tenants)."""
    return groups_and_tenants_for_membership(hub, member_of)[0]


def is_admin(sess) -> bool:
    """True if this session belongs to a **Global Admin** (system-wide) user.

    Handles both permission formats: {"admin": True} and {"role": "admin"}.
    This is the system-wide tier — every /setup, /admin, _ADMIN_API_PREFIXES,
    fleet, aggregate, and user/tenant-management gate reads it. It is NOT
    satisfied by the tenant-admin tier (see :func:`is_tenant_admin`), which is
    tenant-confined and carries no ``admin`` flag.
    """
    # Permissions from the session.
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("admin") or p.get("role") == "admin")


def is_read_only(sess) -> bool:
    """True for a read-only (probe) account: it can view whatever its role
    allows, but the HTTP middleware rejects every write it attempts."""
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("read_only"))


def is_tenant_admin(sess) -> bool:
    """True if this session belongs to a **tenant-level Admin**.

    The tenant-admin tier (``role == "tenant_admin"``) is an admin *within* its
    assigned tenants only: it auto-passes the module-access gates
    (:func:`has_cs_access` / :func:`has_module_access`) and may manage its
    tenants' onboarding PSKs, users, shared-infrastructure writes, and own
    tenant records. It is **tenant-confined** — ``check_tenant_access`` and
    ``filter_session`` (deny-by-default since 21d483e) scope it to
    ``user.tenants`` — and it is **not** a Global Admin (``is_admin`` is False),
    so every system/fleet/cross-tenant gate keeps blocking it. A tenant admin
    with no tenants assigned is denied everything (the tenantless safety net).
    """
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("role") == "tenant_admin")


def has_cs_access(sess) -> bool:
    """True if the session user may use the Simulations (cs) module.

    Global Admins and tenant Admins always pass; otherwise the user's
    permissions must carry an explicit ``cs`` right (set in User Management).
    A tenant Admin is then tenant-confined by ``check_tenant_access``/
    ``filter_session``. Mirrors the frontend ``canSeeModule`` gate in
    WebUI/main.js so nav-hiding and API/WebSocket access agree.
    """
    # Admins pass; otherwise check the right.
    if is_admin(sess) or is_tenant_admin(sess):
        return True
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("cs"))


def has_module_access(sess, right: str) -> bool:
    """True if the session user may use a permission-gated module.

    Global Admins and tenant Admins always pass; otherwise the user's
    permissions must carry an explicit ``right`` (set in User Management).
    Shared by the Network Devices (``nw``) and IPAM (``ipam``) module gates —
    mirrors ``has_cs_access`` so nav-hiding (frontend ``canSeeModule``) and API
    access agree. A tenant Admin is tenant-confined downstream.
    ``right`` is the permissions key (``"nw"`` / ``"ipam"`` / ``"cs"`` …).
    """
    # Admins pass; otherwise check the named right.
    if is_admin(sess) or is_tenant_admin(sess):
        return True
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get(right))


def has_nw_access(sess) -> bool:
    """Network Devices (``nw``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "nw")


def has_ipam_access(sess) -> bool:
    """IPAM (``ipam``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "ipam")


def has_reports_access(sess) -> bool:
    """Reports module (tenant-scoped health reports + scheduled email). Right key
    ``"reports"``; a global admin auto-passes and can run any tenant's report."""
    return has_module_access(sess, "reports")


def has_le_access(sess) -> bool:
    """Certificate Management (``le``) module access gate (see
    ``has_module_access``). Right key is ``"le"`` (set in User Management)."""
    return has_module_access(sess, "le")


def has_console_access(sess) -> bool:
    """Console (``console``) module access gate (see ``has_module_access``).
    Right key is ``"console"`` (set in User Management)."""
    return has_module_access(sess, "console")


def has_firewall_access(sess) -> bool:
    """Firewall (``firewall``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "firewall")


def has_dns_access(sess) -> bool:
    """DNS (``dns``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "dns")


def has_henet_access(sess) -> bool:
    """External DNS / HE.NET (``henet``) module access gate — distinct from
    ``dns`` (see ``has_module_access``) so a user can be granted External DNS
    without full internal-DNS (Unbound) access, or vice versa."""
    return has_module_access(sess, "henet")


def has_dhcp_access(sess) -> bool:
    """DHCP (``dhcp``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "dhcp")


def has_nac_access(sess) -> bool:
    """NAC (``nac``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "nac")


def has_ldap_access(sess) -> bool:
    """Directory/LDAP (``ldap``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "ldap")


def has_pxmx_access(sess) -> bool:
    """Proxmox/Hypervisor (``pxmx``) module access gate (see ``has_module_access``)."""
    return has_module_access(sess, "pxmx")


def has_developer_access(sess) -> bool:
    """Developer Portal (``developer``) module access gate (see
    ``has_module_access``). Right key is ``"developer"`` (set in User
    Management / permission groups). Gates the module's nav + the
    ``/api/environments`` namespace; the portal's CREATE/DELETE endpoints are
    stricter still — Developer Only (see routes/environments.py
    ``_require_developer``), which does NOT auto-pass the tenant-admin tier."""
    return has_module_access(sess, "developer")


def has_developer_write(sess) -> bool:
    """Developer Only tier for the Developer Portal's mutating endpoints
    (create/delete an environment): Global Admin OR an explicit ``developer``
    right. Unlike :func:`has_module_access` the tenant-admin tier does NOT
    auto-pass — environments are developer tooling, not tenant infrastructure,
    so only someone actually granted the Developer right (or a Global Admin)
    may create or delete one."""
    if is_admin(sess):
        return True
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("developer"))


# ── Write tiers (view / write user / tenant-admin) ───────────────────────────
# Layered on the per-module ACCESS rights above. A module-right user is a VIEW
# user (read-only). The ``edit`` right promotes them to a WRITE USER — may edit
# their own tenant's DEDICATED configs, but NOT shared infra. Editing SHARED
# infra is a higher tier still (tenant-admin), and is constrained to the tenant's
# slice. Global Admin does anything. read_scope/write_scope below fold these
# tiers with resource tenancy into a single 'full'/'filtered'/'constrained'/
# 'deny' decision so every module gates identically.

def has_edit_access(sess) -> bool:
    """WRITE-USER tier: may EDIT the caller's own tenant's DEDICATED module
    configs. Global Admin and tenant Admin always; otherwise the explicit global
    ``edit`` right (a non-admin write user). Does NOT grant editing SHARED infra
    (see :func:`can_edit_shared`)."""
    # Admins pass; otherwise the global edit right.
    if is_admin(sess) or is_tenant_admin(sess):
        return True
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("edit"))


def can_edit_shared(sess) -> bool:
    """SHARED-infra write tier: only Global Admin and tenant Admin may CHANGE
    shared infrastructure. A tenant admin's shared writes are still constrained
    to their tenant's slice (see :func:`write_scope`); a plain write user (edit
    right) may view shared but never change it."""
    return is_admin(sess) or is_tenant_admin(sess)


def has_console_write_access(sess) -> bool:
    """Console config-WRITE gate. The global ``edit`` write-user tier subsumes it;
    the legacy per-module ``console_write`` right still grants it (backward
    compat). Admin/tenant-admin pass via has_edit_access."""
    # Write users pass; else the legacy console_write right.
    if has_edit_access(sess):
        return True
    p = (sess or {}).get("user", {}).get("permissions", {})
    return bool(p.get("console_write"))


def read_scope(sess, tenant_id) -> str:
    """How much of a module resource owned by ``tenant_id`` the session may READ:

      * ``"full"``     — the whole device/instance (no tenant filter).
      * ``"filtered"`` — only the tenant-relevant slice (subnet/alias/tag filter).
      * ``"deny"``     — no access (caller raises 403).

    Global Admin → full. A resource DEDICATED to the caller's own tenant → full
    (it's theirs). The SHARED tenant → filtered (shared infra, scoped to the
    viewer). Other-tenant / unassigned → deny. Mirrors spoke_visible_to_session
    but distinguishes own-dedicated (full) from shared (filtered)."""
    # Admin: full. No owner: deny. Shared: filtered.
    if is_admin(sess):
        return "full"
    if not tenant_id:
        return "deny"
    if tenant_is_shared(tenant_id):
        return "filtered"
    # Own tenant: full; anything else: deny.
    allowed = (sess or {}).get("user", {}).get("tenants") or []
    if tenant_among(tenant_id, allowed):
        return "full"
    return "deny"


def write_scope(sess, tenant_id) -> str:
    """How the session may WRITE to a module resource owned by ``tenant_id``:

      * ``"full"``        — mutate the whole device/instance.
      * ``"constrained"`` — mutate ONLY objects in the tenant's slice (the caller
                            must validate each write payload against the filter).
      * ``"deny"``        — no write (caller raises 403).

    Global Admin → full. DEDICATED to the caller's own tenant → full iff the
    caller is a write user or above (has_edit_access), else deny (a view user
    can't write). SHARED tenant → constrained iff the caller may edit shared
    (tenant-admin), else deny (a view/write user can't change shared). Other/
    unassigned → deny."""
    # Admin: full. No owner: deny. Shared: constrained for tenant-admins.
    if is_admin(sess):
        return "full"
    if not tenant_id:
        return "deny"
    if tenant_is_shared(tenant_id):
        return "constrained" if can_edit_shared(sess) else "deny"
    # Own tenant: full for write users; anything else: deny.
    allowed = (sess or {}).get("user", {}).get("tenants") or []
    if tenant_among(tenant_id, allowed):
        return "full" if has_edit_access(sess) else "deny"
    return "deny"


# ── Shared tenant ────────────────────────────────────────────────────────────
# Exactly ONE tenant may carry ``shared: True`` in its config. Its spokes/
# resources are visible to EVERY tenant (like an unassigned spoke used to be),
# but it stays a real tenant for ownership/scoping/quotas/sync — so shared infra
# (a shared lab firewall/DNS/…) has a real tenant home without becoming private.
# The id is cached module-level because ``check_tenant_access`` /
# ``spoke_visible_to_session`` have no ``hub`` handle. StateManager refreshes
# it (refresh_tenant_caches) whenever its tenant records change: on load, in
# update_tenant and in delete_tenant, so no tenant write leaves it stale.
#
# INVARIANT change: an UNASSIGNED spoke (no tenant_id) is NO LONGER global — it's
# admin-only (a holding state until an admin assigns it). Shared infra must live
# in the shared tenant now, not rely on "unassigned = everyone".
_SHARED_TENANT_ID = None
# normalised ``group:<slug>`` -> normalised member tenant ids (incl. sub-groups).
# Cached for the same reason as the shared id (no hub handle).
_GROUP_MEMBERS: dict = {}
# Casefolded ids that tenants spelt differently share: "acme" when "ACME" and
# "acme" (or " ACME ") are stored, or "default" when a "Default" record sits
# beside the built-in Admin tenant. All were saved before StateManager kept
# ids unique. A twin deleted since still counts while the other is stored
# (retired_twin_ids). _norm_tenant_id compares those tenants by exact spelling
# so a member of one never matches the other. Cached for the same reason.
_AMBIGUOUS_TENANT_IDS: frozenset = frozenset()


def retired_twin_ids(tenant_state) -> list:
    """The ids of deleted tenants that differed from a tenant still stored, or
    from the built-in "default", only by case or surrounding spaces, as
    StateManager.delete_tenant keeps them in ``retired_twin_ids``. A deleted
    tenant's per-module records stay tagged with its id, so the access checks
    keep telling that id apart from the survivor's (_case_collisions,
    match_tenant_id). Anything but a list holds none."""
    ids = tenant_state.get("retired_twin_ids") if isinstance(tenant_state, dict) else None
    return [str(t) for t in ids if t is not None] if isinstance(ids, list) else []


def _case_collisions(tenants: dict, retired=()) -> frozenset:
    """Casefolded ids that two or more tenant spellings share, counting the
    built-in Admin tenant ("default"), which exists without a stored record,
    and a deleted twin's id in ``retired`` while a spelling it shares a key
    with is still stored: otherwise records still tagged with the deleted id
    would come to name the survivor."""
    spellings = {ADMIN_TENANT_ID: {ADMIN_TENANT_ID}}
    for tid in tenants:
        key = str(tid).strip().casefold()
        if key:
            spellings.setdefault(key, set()).add(str(tid))
    for tid in retired:
        key = str(tid).strip().casefold()
        if key in spellings:
            spellings[key].add(str(tid))
    return frozenset(key for key, seen in spellings.items() if len(seen) > 1)


def _compute_group_members(tenants: dict) -> dict:
    """Map each tenant group to all its member tenant ids, including those of sub-groups."""
    # Group records and their NetBox group slugs.
    groups = {tid: cfg for tid, cfg in tenants.items()
              if isinstance(cfg, dict) and cfg.get("is_tenant_group")}
    gslug = {tid: str(cfg.get("netbox_tenant_group_slug")
                      or str(tid)[len(TENANT_GROUP_PREFIX):]).strip()
             for tid, cfg in groups.items()}
    out = {}
    # For each group, collect its slug plus every descendant group's slug.
    for tid in groups:
        family, changed = {gslug[tid]}, True
        while changed:
            changed = False
            for gid, gcfg in groups.items():
                if gslug[gid] not in family and str(gcfg.get("parent_group_slug") or "") in family:
                    family.add(gslug[gid])
                    changed = True
        # Members listed on any group in the family.
        members = set()
        for gid, gcfg in groups.items():
            if gslug[gid] in family:
                members.update(str(x).strip() for x in (gcfg.get("member_tenant_slugs") or []) if x)
        # Plain tenants whose group is in the family (id and NetBox slug).
        for mid, mcfg in tenants.items():
            if (isinstance(mcfg, dict) and not mcfg.get("is_tenant_group")
                    and str(mcfg.get("tenant_group_slug") or "") in family):
                members.add(str(mid))
                if mcfg.get("netbox_tenant_slug"):
                    members.add(str(mcfg["netbox_tenant_slug"]))
        # Store with normalized keys and members.
        out[_norm_tenant_id(tid)] = {_norm_tenant_id(m) for m in members if m}
    return out


def first_shared_tenant(tenants) -> Optional[str]:
    """The id of the first record in ``tenants`` flagged shared, or None.

    A legacy record whose id is blank is skipped: a blank id names no tenant,
    and as the shared tenant it would canonicalise to "" (the UNASSIGNED
    marker), putting every unassigned record in every tenant's scope."""
    return next((tid for tid, cfg in (tenants or {}).items()
                 if str(tid).strip() and isinstance(cfg, dict) and cfg.get("shared")), None)


def refresh_tenant_caches(tenant_state) -> Optional[str]:
    """Recompute + cache, from ``tenant_state`` (StateManager.tenant_state),
    the single shared-tenant id, the tenant-group members and the ids only case
    or spaces tell apart (_AMBIGUOUS_TENANT_IDS). Returns the shared id (or
    None). StateManager calls it whenever its tenant records change (load,
    update_tenant or the end of a batch_tenant_writes block around it,
    delete_tenant): a write path that skipped a refresh, such as the tenant
    sync, left a new twin matching its sibling's records."""
    global _SHARED_TENANT_ID, _GROUP_MEMBERS, _AMBIGUOUS_TENANT_IDS
    try:
        # Tenant records, the ids that only case or spaces tell apart (first,
        # as the group keys below are built with _norm_tenant_id), then the
        # cached group membership.
        tenant_state = tenant_state or {}
        tenants = tenant_state.get("tenants", {}) or {}
        ambiguous = _case_collisions(tenants, retired_twin_ids(tenant_state))
        if ambiguous and ambiguous != _AMBIGUOUS_TENANT_IDS:
            logger.warning("Tenants that differ only by case or surrounding spaces (or from the "
                           "built-in 'default', or from a deleted twin) %s: each is matched by "
                           "its exact spelling only", sorted(ambiguous))
        _AMBIGUOUS_TENANT_IDS = ambiguous
        try:
            _GROUP_MEMBERS = _compute_group_members(tenants)
        except Exception:  # noqa: BLE001
            _GROUP_MEMBERS = {}
        # The first tenant flagged shared, never a blank id.
        _SHARED_TENANT_ID = first_shared_tenant(tenants)
    except Exception:
        _SHARED_TENANT_ID = None
    return _SHARED_TENANT_ID


def refresh_shared_tenant(hub):
    """refresh_tenant_caches for ``hub.state``'s tenant state; the shared id
    (or None). Kept for callers, and test hubs, that hold only a hub."""
    global _SHARED_TENANT_ID
    try:
        tenant_state = getattr(hub.state, "tenant_state", {})
    except Exception:  # noqa: BLE001 — a hub without state has no shared tenant
        _SHARED_TENANT_ID = None
        return None
    return refresh_tenant_caches(tenant_state)


def shared_tenant_id():
    """The cached shared-tenant id (or None). Refreshed by refresh_tenant_caches."""
    return _SHARED_TENANT_ID


def _norm_tenant_id(tenant_id) -> str:
    """Canonical comparison form for a tenant id: stripped and casefolded.

    Tenant ids reach us from three places that disagree about capitalisation —
    the picker query string, the tenant records themselves, and per-resource
    bindings/tags — so every comparison between them must go through here.
    Comparing raw strings meant a resource tagged ``"acme"`` was invisible to
    the tenant recorded as ``"ACME"``.

    ``None`` and blanks both canonicalise to ``""``, the UNASSIGNED marker.

    Fails closed for tenants spelt differently that share a canonical id (see
    _AMBIGUOUS_TENANT_IDS): their ids keep their exact spelling, surrounding
    spaces included, so neither tenant, nor any other spelling of it, matches
    the other."""
    if tenant_id is None:
        return ""
    raw = str(tenant_id)
    key = raw.strip().casefold()
    return raw if key in _AMBIGUOUS_TENANT_IDS else key


def with_tenant_keys(rows) -> list:
    """Copies of the dict ``rows``, each with ``tenant_key``: its tenant_id in
    the form the hub compares tenant ids (_norm_tenant_id), so the WebUI
    groups tenants as the hub does instead of re-deriving the case rules in JS
    (Managed Devices). Copies, so the key is never stored; anything that is not
    a dict passes through unchanged."""
    return [dict(r, tenant_key=_norm_tenant_id(r.get("tenant_id"))) if isinstance(r, dict) else r
            for r in rows]


def tenant_is_shared(tenant_id) -> bool:
    """True if the tenant is the configured shared tenant (or literally "shared")."""
    normalized = _norm_tenant_id(tenant_id)
    return bool(normalized) and (normalized == _norm_tenant_id(_SHARED_TENANT_ID)
                                 or normalized == "shared")


def same_tenant(a, b) -> bool:
    """Exact tenant equality (case/blank-insensitive). Used where a manager
    must only ADOPT its own tenant's systems — e.g. DHCP/DNS cluster discovery
    — even when it is shared (shared may manage others, but must not claim a
    tenant's nodes away from that tenant's own coordinator)."""
    return _norm_tenant_id(a) == _norm_tenant_id(b)


def tenant_among(tenant_id, tenants) -> bool:
    """True if ``tenant_id`` is set and is one of ``tenants`` (a session
    user's own tenant list), compared as same_tenant compares (fleet rule
    6.1). A raw ``in`` let a tenant admin assigned "ACME" be refused a
    record or spoke tagged "acme" that the hub's scope filters
    (in_tenant_scope) already count as theirs. Strict: the shared tenant
    matches only when it is in the list."""
    key = _norm_tenant_id(tenant_id)
    return bool(key) and any(_norm_tenant_id(t) == key for t in (tenants or ()))


def granted_tenants(tenants) -> list:
    """A user's tenant grants without blank ones. A blank grant ("" or only
    spaces) names no tenant, and as a picker selection it would read as no
    selection at all (tenant_scope_ids). Anything other than a list, tuple
    or set grants nothing."""
    if not isinstance(tenants, (list, tuple, set)):
        return []
    return [t for t in tenants if t is not None and str(t).strip()]


def raw_tenant_id(value) -> str:
    """A tenant id exactly as stored or given: "" when blank, otherwise with
    any surrounding spaces kept. Stripping it before a compare or a write
    would turn a legacy " ACME " into its twin "ACME" (_AMBIGUOUS_TENANT_IDS);
    same_tenant, tenant_among and tenant_in ignore the spaces themselves
    whenever no such twin exists."""
    if value is None:
        return ""
    raw = str(value)
    return raw if raw.strip() else ""


def tenant_keys_in(mapping, tenant_id) -> list:
    """Every key of ``mapping`` (keyed by tenant id) that names ``tenant_id``
    as same_tenant compares ids: its exact spelling and any other case or
    spaces of it, never a legacy twin's. [] when none does or ``tenant_id``
    is blank."""
    tid = raw_tenant_id(tenant_id)
    if not tid or not mapping:
        return []
    return [k for k in mapping if same_tenant(k, tid)]


def tenant_key_in(mapping, tenant_id):
    """The one key of ``mapping`` (keyed by tenant id) that names
    ``tenant_id`` as same_tenant compares ids: its exact spelling or another
    case or spaces of it, never a legacy twin's. None when none does or
    ``tenant_id`` is blank.

    Raises ValueError when several keys match (a mapping saved with "ACME"
    and "acme" slots for one tenant), even when one is spelt exactly like
    ``tenant_id``. The slots are all that tenant's, and the caller cannot
    tell which one is current. Picking the exact spelling would make the
    answer depend on how the caller spelt the id, and the picker, the tenant
    record and a record's tag disagree about case."""
    hits = tenant_keys_in(mapping, tenant_id)
    if len(hits) > 1:
        names = ", ".join(sorted(repr(str(k)) for k in hits))
        raise ValueError(f"tenant '{raw_tenant_id(tenant_id)}' has {len(hits)} entries that "
                         f"differ only by case or surrounding spaces ({names})")
    return hits[0] if hits else None


def push_tenant_key(hub, tenant_id) -> str:
    """The tenant id a per-tenant sync push for ``tenant_id`` goes under
    (NetBox devices and access-tracker records, ClearPass endpoints and
    network devices): the stored tenant id it names (StateManager.tenant_key:
    its exact spelling, else its one case or space variant), else the id as
    given (a tenant with no record, which the push skips as unbound). "" for
    a blank id, and for one that names several stored twins and so neither.
    The pushes find the tenant's NetBox slug with get_tenant, which ignores
    surrounding spaces, but key their record sets, and pick the ClearPass
    spoke, by stored id. Under any other spelling a replace=True push for
    " ACME" would replace "ACME"'s devices with another set (an empty one for
    a "Sync now" target), or send ACME's endpoints to the shared ClearPass."""
    tid = raw_tenant_id(tenant_id)
    if not tid:
        return ""
    try:
        return hub.state.tenant_key(tid) or tid
    except ValueError:
        logger.warning("tenant id %r names several tenants; not synced", tid)
        return ""


def resolve_openai_tenant(state, raw_tenant) -> str | None:
    """Resolve an OpenAI LLM gateway ``{tenant}`` segment to a canonical tenant ID.

    Accepts either a canonical/case-matched tenant ID or a unique tenant display
    name (case- and surrounding-whitespace-insensitive). Fails closed (returns
    ``None``) on blank inputs, ambiguous IDs, duplicate friendly names, or the
    Shared tenant. Tenant IDs always take precedence over friendly names so one
    tenant's display name can never hijack or shadow another tenant's ID.
    """
    # Reject missing state or blank/non-string tenant segments immediately.
    if state is None or not isinstance(raw_tenant, str) or not raw_tenant.strip():
        return None
    tenants = (getattr(state, "tenant_state", None) or {}).get("tenants") or {}
    tenant_key = getattr(state, "tenant_key", None)
    get_tenant = getattr(state, "get_tenant", None)
    # 1. Try canonical/case-insensitive tenant ID lookup first (IDs beat display names).
    if callable(tenant_key) and (hasattr(state, "tenant_state") or not callable(get_tenant)):
        try:
            key = tenant_key(raw_tenant)
        except ValueError:
            return None
        if key is not None:
            rec = tenants.get(key) if isinstance(tenants, dict) else None
            if tenant_is_shared(key) or (isinstance(rec, dict) and rec.get("shared")):
                return None
            return key
    # 2. Fall back to get_tenant for lightweight test stubs without tenant_state.
    if callable(get_tenant):
        rec = get_tenant(raw_tenant)
        if rec:
            if tenant_is_shared(raw_tenant) or (isinstance(rec, dict) and rec.get("shared")):
                return None
            return raw_tenant
    # 3. Match a unique display name across stored tenants; fail closed on duplicates or Shared.
    if not isinstance(tenants, dict):
        return None
    wanted = raw_tenant.strip().casefold()
    matches = [
        tid for tid, rec in tenants.items()
        if isinstance(rec, dict) and isinstance(rec.get("name"), str)
        and rec["name"].strip().casefold() == wanted
    ]
    if len(matches) != 1:
        return None
    tid = str(matches[0])
    rec = tenants[matches[0]]
    if tenant_is_shared(tid) or rec.get("shared"):
        return None
    return tid


def openai_gateway_path(state, tenant_id) -> str | None:
    """Return the friendly-name OpenAI gateway base path for ``tenant_id``, or None.

    Returns ``/api/llm/openai/<encoded-name>/v1`` only when the tenant's display
    name is non-empty, contains no path/query/fragment/control characters, and
    resolves uniquely back to ``tenant_id`` via :func:`resolve_openai_tenant`.
    """
    # Require a concrete non-Shared tenant record.
    if state is None or not isinstance(tenant_id, str) or not tenant_id.strip():
        return None
    get_tenant = getattr(state, "get_tenant", None)
    rec = get_tenant(tenant_id) if callable(get_tenant) else None
    if not isinstance(rec, dict) or rec.get("shared") or tenant_is_shared(tenant_id):
        return None
    # Validate the display name is URL-safe and round-trips uniquely back to tenant_id.
    name = rec.get("name")
    if not isinstance(name, str):
        return None
    clean = name.strip()
    if (not clean or clean in (".", "..")
            or any(ch in clean for ch in ("/", "\\", "%", "?", "#"))
            or any(ord(ch) < 32 for ch in clean)):
        return None
    if resolve_openai_tenant(state, clean) != tenant_id:
        return None
    return f"/api/llm/openai/{quote(clean, safe='')}/v1"


def drop_blank_grants(user):
    """A copy of a session's user record without blank tenant grants.

    "tenants" keeps only granted_tenants, and a blank tenant_id becomes the
    first remaining grant (or None). Applied wherever a session's user is
    built or restored (login, OIDC, impersonation, API tokens, the saved
    sessions file), so a blank grant stored before the routes refused one
    never reaches a scope check. A non-dict is returned unchanged."""
    if not isinstance(user, dict):
        return user
    out = dict(user)
    if out.get("tenants") is not None:
        out["tenants"] = granted_tenants(out["tenants"])
    tid = out.get("tenant_id")
    if tid is not None and not str(tid).strip():
        grants = granted_tenants(out.get("tenants"))
        out["tenant_id"] = grants[0] if grants else None
    return out


def match_tenant_id(tenant_id, known, retired=()):
    """The id in ``known`` that ``tenant_id`` names, or None.

    The exact spelling wins. Otherwise the single id in ``known`` equal to it
    ignoring case and surrounding spaces, as _norm_tenant_id compares ids.
    Raises ValueError when several ids match that way (tenants saved before
    StateManager kept ids unique) instead of guessing which one is meant: the
    caller would act on another tenant's record. It raises too when one does
    and so does a deleted twin's id in ``retired`` (retired_twin_ids): the
    access checks still tell the two apart, and a repeated delete of the
    deleted twin must not remove the survivor. A blank id names nothing."""
    # A blank id names nothing; the exact spelling wins.
    if tenant_id is None or not str(tenant_id).strip():
        return None
    raw = str(tenant_id)
    if raw in known:
        return raw
    # Otherwise the ids equal to it ignoring case and spaces: several is ambiguous.
    key = raw.strip().casefold()
    hits = sorted(str(k) for k in known if str(k).strip().casefold() == key)
    if len(hits) > 1:
        raise ValueError(f"tenant id '{raw}' matches {len(hits)} tenants that differ only by case "
                         f"or surrounding spaces ({', '.join(map(repr, hits))}); use the exact id")
    # So is one beside a deleted twin's id (one stored again is a plain tenant).
    gone = sorted(str(r) for r in retired
                  if str(r).strip().casefold() == key and str(r) not in known)
    if hits and gone:
        raise ValueError(f"tenant id '{raw}' differs only by case or surrounding spaces from "
                         f"tenant '{hits[0]}' and from deleted tenant(s) "
                         f"{', '.join(map(repr, gone))}; use the exact id")
    return hits[0] if hits else None


def goes_with_deleted_tenant(tenant_id, deleted, remaining) -> bool:
    """Whether a user's grant or a spoke's tag goes with tenant ``deleted``.

    It does when it is ``deleted`` in any case or surrounding spaces, unless
    it is exactly the id of a tenant in ``remaining`` (ids still stored, plus
    the built-in "default"), such as a legacy "acme" beside "ACME" or the
    built-in "default" beside a "Default" record: that one names the twin.
    A third spelling ("Acme") named neither twin while both existed (access
    compares ambiguous ids by exact spelling), but left behind it would name
    the survivor and widen what its holder sees, so it goes too."""
    if tenant_id is None or str(tenant_id) in remaining:
        return False
    return str(tenant_id).strip().casefold() == str(deleted).strip().casefold()


def tenant_may_manage(manager_tenant, target_tenant) -> bool:
    """The single cross-tenant management rule: an agent/spoke may only
    manage, coordinate, cluster with or load roles onto systems in its OWN
    tenant. The shared tenant is the sole exception and may manage systems in
    any tenant (e.g. an LRB agent must never manage a DXP agent, but a shared
    DHCP coordinator may manage everyone's Kea workers). Unassigned ("") only
    matches unassigned; capitalisation never matters."""
    # Same tenant always may.
    m = _norm_tenant_id(manager_tenant)
    if m == _norm_tenant_id(target_tenant):
        return True
    # Otherwise only the shared tenant may manage others.
    return tenant_is_shared(m)


# ── Tenant picker scoping ────────────────────────────────────────────────────
# ``default`` is the built-in ADMIN tenant (routes/tenants_users.py renders it
# as "ADMIN" and synthesises it when absent), NOT an "All tenants" view. The
# rule — named in routes/nw.py as "ADMIN(default) must not accumulate across
# tenants" — is that the ADMIN scope covers UNASSIGNED resources and resources
# explicitly bound to ``default``, plus shared infra, but never another
# tenant's dedicated resources.
ADMIN_TENANT_ID = "default"

# The owner ``spoke_data_owner`` gives a spoke whose data belongs to no one
# tenant: a NAC spoke serving several tenants' ClearPass records, or a
# tenant's spoke the hub pushed its own ClearPass record. It is not a tenant id, so
# ``tenant_in`` and ``spoke_visible_to_session`` match it for nobody but a
# Global Admin with no tenant selected. ADMIN would not do: non-admin users
# can be members of the ADMIN tenant, and its scope never covers another
# tenant's dedicated resources.
ADMIN_ONLY_OWNER = "<admin only>"


def tenant_scope_ids(requested) -> Optional[set]:
    """Effective tenant ids for a picker selection.

    ``None`` or ``""`` (no ``?tenant=`` at all) means an unscoped
    programmatic call: no filtering. ``default`` expands to
    ``{"", "default"}`` plus the shared tenant. Any other id expands to itself
    plus the shared tenant. An id of only spaces names no tenant, so it gets
    the shared tenant alone: a blank tenant reaching here (a legacy blank
    record or grant) must fail closed, not widen to the whole fleet.

    Every id in the returned set is canonicalised by ``_norm_tenant_id``; the
    set is only ever consumed by ``in_tenant_scope``, which canonicalises the
    resource side the same way, so the two can never disagree on spelling.
    """
    # No selection means unscoped.
    if requested is None or requested == "":
        return None
    normalized = _norm_tenant_id(requested)

    # Blank names no tenant; Admin covers unassigned + default; others cover
    # themselves (and group members).
    if not normalized:
        scope = set()
    elif normalized == ADMIN_TENANT_ID:
        scope = {"", ADMIN_TENANT_ID}
    else:
        scope = {normalized}
        # A tenant GROUP selection covers every member tenant underneath it.
        scope |= _GROUP_MEMBERS.get(normalized, set())

    # Shared infra is always in scope. A blank shared id names no tenant, so
    # it never adds "" (every unassigned record) to the scope.
    shared_id = _norm_tenant_id(shared_tenant_id())
    if shared_id:
        scope.add(shared_id)
    return scope


def in_tenant_scope(tenant_id, scope: Optional[set]) -> bool:
    """Whether a resource's tenant belongs to ``scope`` (from tenant_scope_ids).

    A ``None`` scope matches everything. ``tenant_id`` is canonicalised so that
    ``None`` and blanks both read as UNASSIGNED ("") and capitalisation never
    decides visibility."""
    if scope is None:
        return True
    # Direct match, or the shared tenant.
    normalized = _norm_tenant_id(tenant_id)
    if normalized in scope:
        return True
    return tenant_is_shared(normalized)


def spoke_is_unbound(hub, spoke_id) -> bool:
    """Whether ``spoke_id`` is NOT dedicated to a real tenant — i.e. it is
    UNASSIGNED, or bound to the SHARED tenant, or to the ADMIN tenant.

    Callers that fall back to "the global spoke" when no real tenant is
    selected (``hub.get_hypervisor_spoke()`` returns whichever hypervisor/
    simulation spoke happens to be connected) must gate that fallback on this,
    or the ADMIN/Default view silently picks up a spoke BOUND to some other
    tenant and reports that tenant's data as the admin's own — the reported
    leak. Shared infra is deliberately included: shared is visible to every
    tenant AND to the global admin.

    Fails CLOSED (False) if the binding can't be read. A spoke with no
    ``module_metadata`` entry at all is the ordinary UNASSIGNED case, not a
    failure, and returns True."""
    if not spoke_id:
        return False
    # Read the spoke's tenant binding; fail closed.
    try:
        md = (hub.state.system_state.get("module_metadata", {}) or {})
        tenant_id = (md.get(spoke_id, {}) or {}).get("tenant_id")
    except Exception:  # noqa: BLE001 - unreadable binding → never leak
        return False
    # Unassigned, shared, or admin-bound counts as unbound.
    return tenant_is_unbound(tenant_id)


def tenant_is_unbound(tenant_id) -> bool:
    """Whether ``tenant_id`` names no real tenant: unassigned, the shared
    tenant, or the ADMIN tenant. The rule ``spoke_is_unbound`` applies to a
    spoke's binding, shared so a record's tenant is judged the same way."""
    normalized = _norm_tenant_id(tenant_id)
    return not normalized or tenant_is_shared(normalized) or normalized == ADMIN_TENANT_ID


# ── NW per-tenant poll config (jitter / caps / default cadence) ──────────────
# Global admin defaults live in global_config.nw_poll_* (set on Setup → Module
# Management). A tenant-admin may override them for THEIR tenant under
# global_config.nw_tenant_cfg[tenant_id]["poll"]; the override wins per-key,
# else the global default applies. Both sites that build a spoke's UPDATE_CONFIG
# payload (main.py on connect, routes/nw.py _nw_push_fleet on re-push) call this
# with the spoke's owning tenant so each tenant's spoke gets that tenant's knobs.
def nw_spoke_tenant(hub, spoke_id) -> str:
    """Owning tenant_id of ``spoke_id`` from module_metadata ('' if unassigned)."""
    try:
        md = hub.state.system_state.get("module_metadata", {}) or {}
        return (md.get(spoke_id, {}) or {}).get("tenant_id") or ""
    except Exception:
        return ""


def nw_poll_cfg_for_tenant(hub, tenant_id) -> dict:
    """Merged NW poll knobs for ``tenant_id``: per-tenant override
    (``nw_tenant_cfg[tenant]['poll']``) falling back per-key to the global
    admin defaults (``nw_poll_*``). Values may be None → the spoke applies its
    own built-in default. Returns the four UPDATE_CONFIG payload keys."""
    # Global config and this tenant's poll override.
    gc = hub.state.system_state.get("global_config", {}) or {}
    ov = {}
    if tenant_id:
        ov = (((gc.get("nw_tenant_cfg") or {}).get(tenant_id) or {}).get("poll") or {})

    def pick(okey, gkey):
        """The tenant override if set, else the global default."""
        v = ov.get(okey)
        return v if v is not None else gc.get(gkey)

    return {
        "default_poll_interval": pick("default_interval", "nw_poll_default_interval"),
        "poll_jitter_frac": pick("jitter_frac", "nw_poll_jitter_frac"),
        "max_poll_per_tick": pick("max_per_tick", "nw_poll_max_per_tick"),
        "max_poll_concurrency": pick("max_concurrency", "nw_poll_max_concurrency"),
        # Reachability-sweep cadence (seconds; 0 = disable the ICMP ping sweep).
        # None → the spoke's built-in 5-min default.
        "ping_interval": pick("ping_interval", "nw_ping_interval"),
    }


def spoke_visible_to_session(sess, tenant_id) -> bool:
    """Authoritative spoke/resource-LIST visibility by its owning tenant_id.

    Admin → all. Shared tenant → every user. The user's own tenant → yes.
    Unassigned (no tenant_id) → admin-only (was global). Mirrors the WebUI
    ``_spokeVisibleToTenant``. NOTE: this gates whether a spoke/firewall/device
    APPEARS in a list — object-level records are still subnet/tag-scoped by the
    ``filter_tenant`` / ``gate_record`` paths, and WRITES still go through the
    shared-infra-write gate (tenant-admin, ``?tenant=`` owned), unchanged.
    """
    # Admin sees all; unassigned is admin-only; shared is visible to everyone.
    if is_admin(sess):
        return True
    if not tenant_id:
        return False
    if tenant_is_shared(tenant_id):
        return True
    # Otherwise the user's own tenants.
    allowed = (sess or {}).get("user", {}).get("tenants") or []
    return tenant_among(tenant_id, allowed)


def hypervisor_owned_by_caller(hub, sess, spoke_id: str) -> bool:
    """True iff the hypervisor ``spoke_id`` is BOUND to one of the caller's OWN
    tenants — the caller owns the whole host, so they own every VM on it.

    This is the ownership path the VM console/control gates were missing:
    ``vm_in_tenant_scope`` attributes a VM only by its Proxmox TAG or its live
    IP∈prefix, but a STOPPED VM (or one with no guest agent — appliances,
    routers, freshly-installed OSes) exposes NO live IP to attribute, and many
    fleets never tag individual VMs. So a tenant admin who owns a bound
    hypervisor could open its HOST shell (which gates on spoke binding) yet was
    denied a VM's console ("not authorized for this VM's tenant") — the reported
    bug. Allowing whole-host ownership here closes that gap.

    STRICT (not ``spoke_visible_to_session``): the host must be bound to a tenant
    the caller actually belongs to. A SHARED/unbound hypervisor (no binding) →
    False, so a multi-tenant host still falls through to per-VM tag/subnet
    attribution (isolation preserved). Mirrors ``can_bind_spoke`` + the host-shell
    gate. Admin → True."""
    # Admin always; nothing to check without a spoke id.
    if is_admin(sess):
        return True
    if not spoke_id:
        return False
    # The tenant the hypervisor spoke is bound to.
    try:
        spoke_tenant = hub.state.get_spoke_tenant(spoke_id) or ""
    except Exception:  # noqa: BLE001
        spoke_tenant = ""
    if not spoke_tenant:
        return False
    # Caller's tenants (falling back to their primary tenant).
    return tenant_among(spoke_tenant, _session_tenants(sess))


def spoke_owner_tenant(hub, spoke_id) -> Optional[str]:
    """The tenant ``spoke_id`` is dedicated to, or None when it is unassigned
    or bound to the shared tenant. Everything a dedicated spoke/agent reports
    belongs to its tenant: the same IP can exist in several tenants' VRFs, so
    attribution only applies to shared/unassigned spokes (nw scans on a
    dedicated agent still skip other tenants' prefixes in its own VRFs)."""
    if not spoke_id:
        return None
    try:
        # The spoke's bound tenant; shared or none means no owner.
        tid = raw_tenant_id(hub.state.get_spoke_tenant(spoke_id))
    except Exception:  # noqa: BLE001
        return None
    if not tid or tenant_is_shared(tid):
        return None
    return tid


def tenant_in(tenant, selected) -> bool:
    """``tenant`` is the ``selected`` tenant or a member of the selected group."""
    t, s = _norm_tenant_id(tenant), _norm_tenant_id(selected)
    return bool(t) and (t == s or t in _GROUP_MEMBERS.get(s, set()))


def _session_tenants(sess) -> list:
    """The session user's tenant ids as stored (raw_tenant_id), falling back
    to their primary tenant_id."""
    user = (sess or {}).get("user", {}) or {}
    tids = [t for t in map(raw_tenant_id, user.get("tenants") or []) if t]
    primary = raw_tenant_id(user.get("tenant_id"))
    return tids or ([primary] if primary else [])


def _session_tenant_id(sess) -> str:
    """The session user's primary tenant id, the one ``resolve_prefixes`` uses."""
    return str(((sess or {}).get("user", {}) or {}).get("tenant_id") or "")


def firewall_owner_tenant(hub, firewall_id) -> Optional[str]:
    """The tenant a firewall is dedicated to: its own non-shared ``tenant_id``,
    else its spoke's (``spoke_owner_tenant``). None for a shared firewall."""
    if not firewall_id:
        return None
    # Find the firewall's config record.
    try:
        fws = hub.state.system_state.get("global_config", {}).get("firewalls", []) or []
        fw = next((f for f in fws if isinstance(f, dict) and f.get("id") == firewall_id), None)
    except Exception:  # noqa: BLE001
        fw = None
    if not fw:
        return None
    # Its own dedicated tenant, else its spoke's.
    tid = raw_tenant_id(fw.get("tenant_id"))
    if tid and not tenant_is_shared(tid):
        return tid
    return spoke_owner_tenant(hub, fw.get("spoke_id"))


# Config lists whose records can make a spoke a tenant's own instance.
_INSTANCE_LISTS = ("dns_instances", "dhcp_instances", "firewalls")


def source_owner_tenant(hub, spoke_id) -> Optional[str]:
    """The tenant a DNS/DHCP/firewall source spoke is dedicated to: the
    spoke's own binding (``spoke_owner_tenant``), else the tenant of the
    ``dns_instances``/``dhcp_instances``/``firewalls`` records that point at
    it (a tenant admin's self-configured instance, the same records
    ``_dns_spoke_for_request`` and ``_dhcp_spoke_for_request`` route by).
    None for a shared source, or unless every record on the spoke names the
    same non-shared tenant (a spoke serving a shared record too stays shared,
    which cuts more, never less)."""
    owner = spoke_owner_tenant(hub, spoke_id)
    if owner or not spoke_id:
        return owner
    # Tenants of the instance records on this spoke, one per tenant as
    # same_tenant compares them (a legacy " ACME " twin stays apart from "ACME").
    try:
        gc = hub.state.system_state.get("global_config", {}) or {}
    except Exception:  # noqa: BLE001
        return None
    tids = {_norm_tenant_id(t): t for t in (
        raw_tenant_id(r.get("tenant_id"))
        for key in _INSTANCE_LISTS for r in (gc.get(key) or [])
        if isinstance(r, dict) and r.get("spoke_id") == spoke_id)}
    if len(tids) != 1:
        return None
    tid = next(iter(tids.values()))
    return None if not tid or tenant_is_shared(tid) else tid


_MODULE_TYPE_ALIASES = {
    "client-sim": "simulation", "cs": "simulation",
    "cppm": "nac", "clearpass": "nac",
    "pxmx": "hypervisor", "proxmox": "hypervisor",
    "le": "certificates", "opn": "firewall", "opnsense": "firewall",
    "netbox": "ipam", "ldap": "directory", "truenas": "storage",
}


def canon_module_type(module_type) -> str:
    """Canonical module type, so aliases (``Client-Sim``/``simulation``,
    ``cppm``/``nac``, ...) compare equal."""
    mt = str(module_type or "").strip().lower()
    return _MODULE_TYPE_ALIASES.get(mt, mt)


def _dict_attr(obj, name) -> dict:
    """Attribute ``name`` of ``obj`` if it is a dict, else an empty dict."""
    val = getattr(obj, name, None)
    return val if isinstance(val, dict) else {}


def _module_metadata(hub) -> dict:
    """The hub's persisted module_metadata dict (empty if missing)."""
    # Fetch system_state.module_metadata defensively.
    ss = _dict_attr(getattr(hub, "state", None), "system_state")
    md = ss.get("module_metadata")
    return md if isinstance(md, dict) else {}


def spoke_module_type(hub, spoke_id) -> str:
    """Canonical module type of ``spoke_id``: the live registry, else the type
    persisted in ``module_metadata`` (covers offline spokes)."""
    if not spoke_id:
        return ""
    # Resolve the spoke's primary key.
    try:
        pk = hub._primary_key(spoke_id)
    except Exception:  # noqa: BLE001
        pk = spoke_id
    pk = pk if isinstance(pk, str) else spoke_id
    # Live registry first, then persisted metadata.
    live = _dict_attr(hub, "spoke_module_types")
    md = _module_metadata(hub)
    mt = live.get(pk) or live.get(spoke_id)
    if not mt:
        meta = md.get(pk) or md.get(spoke_id) or {}
        mt = meta.get("module_type") if isinstance(meta, dict) else ""
    return canon_module_type(mt) if isinstance(mt, str) else ""


def tenant_has_own_spoke(hub, tenant_id, module_type) -> bool:
    """``tenant_id`` has at least one spoke of ``module_type`` bound to it
    (exactly, non-shared; connected or known offline). Such a tenant is out of
    the shared environment for that module: shared/unassigned spokes of the
    type are hidden from it, never IP-routed. A group owns only a spoke bound
    to the group itself. The ADMIN tenant never counts (it is the admin view)."""
    # Admin, shared, or blank tenants never own spokes.
    t = _norm_tenant_id(tenant_id)
    mt = canon_module_type(module_type)
    if not t or not mt or t == ADMIN_TENANT_ID or tenant_is_shared(t):
        return False
    # Scan every known spoke for one of this type bound to this tenant.
    md = _module_metadata(hub)
    for sid in set(md) | set(_dict_attr(hub, "spoke_module_types")):
        meta = md.get(sid)
        st = meta.get("tenant_id") if isinstance(meta, dict) else None
        if not st:
            try:
                st = hub.state.get_spoke_tenant(sid)
            except Exception:  # noqa: BLE001
                st = None
        if (isinstance(st, str) and _norm_tenant_id(st) == t
                and spoke_module_type(hub, sid) == mt):
            return True
    return False


def tenant_has_own_firewall(hub, tenant_id) -> bool:
    """``tenant_id`` has a dedicated firewall (a ``global_config["firewalls"]``
    record whose owner — its own tenant_id, else its spoke's — is exactly this
    tenant) or a firewall spoke of its own. Such a tenant no longer sees
    shared firewalls."""
    # Admin, shared, or blank tenants never own firewalls.
    t = _norm_tenant_id(tenant_id)
    if not t or t == ADMIN_TENANT_ID or tenant_is_shared(t):
        return False
    # Any configured firewall owned by this tenant?
    gc = _dict_attr(getattr(hub, "state", None), "system_state").get("global_config")
    fws = (gc.get("firewalls") if isinstance(gc, dict) else None) or []
    for fw in fws:
        if isinstance(fw, dict):
            owner = firewall_owner_tenant(hub, fw.get("id")) if fw.get("id") else None
            if owner and _norm_tenant_id(owner) == t:
                return True
    # Or a firewall spoke of its own.
    return tenant_has_own_spoke(hub, t, "firewall")


def tenant_has_own_nac(hub, tenant_id) -> bool:
    """``tenant_id`` has its own ClearPass: a ``nac_instances`` record of its
    own (bound to any spoke or to none, connected or not) or a NAC spoke
    bound to it. Such a tenant no longer sees the shared ClearPass, the way
    ``tenant_has_own_firewall`` counts firewall records. Counting an offline
    or unapproved record too keeps the tenant from silently falling back to
    the shared ClearPass whenever its own spoke drops."""
    # Admin, shared, or blank tenants never own a ClearPass.
    t = _norm_tenant_id(tenant_id)
    if not t or t == ADMIN_TENANT_ID or tenant_is_shared(t):
        return False
    # Any NAC instance record of this tenant? Read as the NAC resolvers do.
    try:
        gc = hub.state.get_global_config() or {}
    except Exception:  # noqa: BLE001
        gc = {}
    for rec in gc.get("nac_instances") or []:
        if isinstance(rec, dict) and _norm_tenant_id(rec.get("tenant_id")) == t:
            return True
    # Or a NAC spoke of its own.
    return tenant_has_own_spoke(hub, t, "nac")


def tenant_has_own_storage(hub, tenant_id) -> bool:
    """``tenant_id`` has its own TrueNAS: a ``truenas_appliances`` record
    stamped with the tenant (bound to any spoke or to none) or a storage spoke
    bound to it. Such a tenant no longer sees the shared TrueNAS, the way
    ``tenant_has_own_nac`` counts ClearPass records."""
    # Admin, shared, or blank tenants never own a TrueNAS.
    t = _norm_tenant_id(tenant_id)
    if not t or t == ADMIN_TENANT_ID or tenant_is_shared(t):
        return False
    # Any appliance record of this tenant?
    gc = _dict_attr(getattr(hub, "state", None), "system_state").get("global_config")
    for rec in (gc.get("truenas_appliances") if isinstance(gc, dict) else None) or []:
        if isinstance(rec, dict) and _norm_tenant_id(rec.get("tenant_id")) == t:
            return True
    # Or a storage spoke of its own.
    return tenant_has_own_spoke(hub, t, "storage")


def firewall_dhcp_prefixes(hub, tenant_id, prefixes):
    """The prefixes global search's firewall DHCP leg filters on. A shared
    firewall serves the common routing domain (``shared_slice_prefixes``), so a
    prefix the tenant has only in its own VRF is dropped; a tenant with its own
    firewall (bound spoke or its own ``firewalls`` record) keeps them all.

    Keeping them all holds in every shared-access mode: that leg is sent only
    to the tenant's own firewall spoke (``scoped_spoke_of_type`` never falls
    back to a shared firewall once the tenant owns one, ``allow`` included),
    and an own firewall serves the tenant's VRF."""
    if tenant_has_own_firewall(hub, tenant_id):
        return list(prefixes or [])
    return shared_slice_prefixes(hub, tenant_id, prefixes or [], "firewall")


# Per-tenant "Shared access" setting (Global Admin, Setup → Tenants):
#   auto  — default: hide a module's shared resources once the tenant owns its own
#   allow — always see shared resources, even with its own spokes
#   deny  — never see shared resources
SHARED_ACCESS_MODES = ("auto", "allow", "deny")


def tenant_shared_access(hub, tenant_id) -> str:
    """The tenant's shared-access mode (``auto`` when unset or unknown)."""
    t = _norm_tenant_id(tenant_id)
    if not t:
        return "auto"
    tenants = (getattr(getattr(hub, "state", None), "tenant_state", None) or {}).get("tenants") or {}
    rec = tenants.get(tenant_id)
    if not isinstance(rec, dict):
        rec = next((c for tid, c in tenants.items() if _norm_tenant_id(tid) == t), None)
    mode = str((rec or {}).get("shared_access") or "auto").strip().lower()
    return mode if mode in SHARED_ACCESS_MODES else "auto"


def tenant_left_shared(hub, tenant_id, module_type) -> bool:
    """True when ``module_type``'s shared resources are hidden from ``tenant_id``.
    Follows the tenant's shared-access mode; ``auto`` hides them once the tenant
    owns its own ``module_type`` (``"firewall"`` → ``tenant_has_own_firewall``,
    ``"nac"`` → ``tenant_has_own_nac``).
    No tenant, ADMIN or the shared tenant itself → False."""
    t = _norm_tenant_id(tenant_id)
    if not t or t == ADMIN_TENANT_ID or tenant_is_shared(t):
        return False
    mode = tenant_shared_access(hub, t)
    if mode != "auto":
        return mode == "deny"
    # Firewalls and NAC also count the tenant's own records, not only spokes.
    mt = canon_module_type(module_type)
    if mt == "firewall":
        return tenant_has_own_firewall(hub, tenant_id)
    if mt == "nac":
        return tenant_has_own_nac(hub, tenant_id)
    if mt == "storage":
        return tenant_has_own_storage(hub, tenant_id)
    return tenant_has_own_spoke(hub, tenant_id, module_type)


def tenant_shared_fallback_blocked(hub, tenant_id, module_type) -> bool:
    """For single-spoke pickers: True when ``tenant_id`` must NOT fall back to the
    shared ``module_type`` spoke — it owns one (use it, even offline) or its
    shared access is denied."""
    return (tenant_has_own_spoke(hub, tenant_id, module_type)
            or tenant_left_shared(hub, tenant_id, module_type))


def scoped_spoke_of_type(hub, tenant_id, module_type) -> Optional[str]:
    """Single-spoke pick for ``module_type``: the tenant's own connected spoke
    when it owns one (None if all of them are offline — never a shared
    fallback), else the first connected spoke of that type (legacy).

    A firewall is also the tenant's own when its ``firewalls`` record names
    the tenant (an unbound spoke, as ``tenant_has_own_firewall`` counts it),
    so the firewall pick goes to that record's spoke."""
    want = canon_module_type(module_type)
    t = _norm_tenant_id(tenant_id)
    # Spokes of the tenant's own firewall records (firewall only).
    own_fw_spokes = set()
    if want == "firewall" and t:
        gc = _dict_attr(getattr(hub, "state", None), "system_state").get("global_config")
        for fw in (gc.get("firewalls") if isinstance(gc, dict) else None) or []:
            if (isinstance(fw, dict) and fw.get("id") and fw.get("spoke_id")
                    and _norm_tenant_id(firewall_owner_tenant(hub, fw["id"])) == t):
                own_fw_spokes.add(fw["spoke_id"])
    # Tenant has no own spoke: fall back to any spoke of the type (unless denied).
    if not own_fw_spokes and not tenant_has_own_spoke(hub, tenant_id, module_type):
        return None if tenant_left_shared(hub, tenant_id, module_type) else hub.get_spoke_by_type(module_type)
    # Find the tenant's connected, approved spoke of this type.
    active = getattr(hub, "active_connections", None) or {}
    approved = _dict_attr(hub, "approved_modules")
    for sid, mt in list(_dict_attr(hub, "spoke_module_types").items()):
        if (canon_module_type(mt) == want and sid in active and approved.get(sid, False)
                and (sid in own_fw_spokes
                     or _norm_tenant_id(spoke_owner_tenant(hub, sid)) == t)):
            return sid
    return None


def spoke_data_owner(hub, spoke_id) -> Optional[str]:
    """The tenant whose data ``spoke_id`` serves, for the read and write
    gates below. For most modules that is the spoke's own binding
    (``spoke_owner_tenant``). A NAC spoke serves whichever ClearPass the
    hub pushes it, and a ``nac_instances`` record keeps its tenant when
    Setup → NAC moves it to another spoke, so the hub's
    ``get_nac_spoke_owner`` decides for NAC: the one tenant the spoke serves
    alone, ``ADMIN_ONLY_OWNER`` when it serves no one tenant alone, and None
    for the shared ClearPass, which the subnet filter narrows for every
    reader."""
    if spoke_id and spoke_module_type(hub, spoke_id) == "nac":
        owner_of = getattr(hub, "get_nac_spoke_owner", None)
        if callable(owner_of):
            return owner_of(spoke_id)
    return spoke_owner_tenant(hub, spoke_id)


def _shared_spoke_masked(hub, spoke_id, tid, firewall_id=None) -> bool:
    """A shared/unassigned spoke's (or shared firewall's) data is hidden from
    ``tid`` because ``tid`` owns its own of that module."""
    # Firewall data uses the firewall rule; spokes use their module type.
    mt = "firewall" if firewall_id else spoke_module_type(hub, spoke_id)
    return bool(mt) and tenant_left_shared(hub, tid, mt)


def _owned_spoke_visible(hub, sessions, request, spoke_id, explicit_tenant=None,
                         owner=None, firewall_id=None) -> Optional[bool]:
    """Read visibility of data from a tenant-dedicated spoke: shown when the
    reader's selected/effective tenant is the owner or a group containing it
    (a Global Admin with no selection sees all), hidden otherwise. The owner
    is the tenant whose data the spoke serves (``spoke_data_owner``: for NAC
    the tenant of the ClearPass it is pushed). A shared/unassigned spoke is
    hidden (False) from a tenant that owns its own of the same module
    (``tenant_left_shared``). None otherwise (the IP filter applies)."""
    # Find the owner; nothing to decide for unidentified data.
    owner = owner or spoke_data_owner(hub, spoke_id)
    if not owner and not (spoke_id or firewall_id):
        return None
    # Unauthenticated: hide owned data.
    sess = session_user(sessions, request)
    if not sess:
        return False if owner else None
    # Selected tenant from the query string, if not passed in.
    if explicit_tenant is None:
        try:
            explicit_tenant = request.query_params.get("tenant")
        except Exception:  # noqa: BLE001
            explicit_tenant = None
    tid = effective_tenant(sessions, request, explicit_tenant)
    if tid:
        return _spoke_visible_to_tenant(hub, spoke_id, tid, owner, firewall_id)
    # No tenant selected: admins see owned data; shared data goes to the IP filter.
    return is_admin(sess) if owner else None


def _spoke_visible_to_tenant(hub, spoke_id, tid, owner=None,
                             firewall_id=None) -> Optional[bool]:
    """``_owned_spoke_visible`` for a reader whose effective tenant is ``tid``
    (non-empty), with no session: the answer depends only on ``tid``."""
    # Find the owner; nothing to decide for unidentified data.
    owner = owner or spoke_data_owner(hub, spoke_id)
    if not owner and not (spoke_id or firewall_id):
        return None
    # Shared spoke: hidden if the tenant has its own; otherwise let the IP filter decide.
    if not owner:
        return False if _shared_spoke_masked(hub, spoke_id, tid, firewall_id) else None
    # Owned spoke: the owner must be the tenant or in the selected group.
    return tenant_in(owner, tid)


def _owned_spoke_writable(hub, sess, spoke_id, owner=None,
                          firewall_id=None) -> Optional[bool]:
    """Write/control counterpart of ``_owned_spoke_visible``: any of the
    caller's tenants owns (or is a group containing) the dedicated spoke's
    tenant (``spoke_data_owner``). A shared/unassigned spoke is not writable
    when every one of the caller's tenants owns its own of that module. None
    otherwise."""
    # Owner of the spoke; admins may write dedicated spokes.
    owner = owner or spoke_data_owner(hub, spoke_id)
    if is_admin(sess):
        return True if owner else None
    # Shared spoke: not writable if every caller tenant has its own.
    if not owner:
        tids = _session_tenants(sess)
        if (spoke_id or firewall_id) and tids and all(
                _shared_spoke_masked(hub, spoke_id, t, firewall_id) for t in tids):
            return False
        return None
    # Owned spoke: writable if any caller tenant matches the owner.
    return any(tenant_in(owner, t) for t in _session_tenants(sess))


async def tenant_admin_console_allowed(hub, sess, spoke_id: str) -> bool:
    """True iff a TENANT ADMIN may console/control any VM on hypervisor
    ``spoke_id`` because the operator has explicitly opted that hypervisor into
    tenant-admin access.

    WHY THIS EXISTS: the console/control gates attribute a VM to a tenant by
    Proxmox TAG or IP∈prefix (:func:`vm_in_tenant_scope`). A SHARED/unbound
    hypervisor whose VMs are neither tagged for the tenant nor covered by the
    tenant's NetBox prefixes CANNOT be attributed, so a tenant admin who
    legitimately manages that lab was denied ("not authorized for this VM's
    tenant") even though a Global Admin consoles it fine — the reported bug on a
    flat/untagged lab where per-VM tenant scoping was never configured.

    Mirrors the host-shell trust model (``pxmx_create_shell``): on an UNBOUND
    hypervisor (shared infra) — or one bound to the caller's OWN tenant — a
    Tenant Admin is granted whole-host VM access when the hypervisor's Setup →
    Hypervisors config OPTS IN, via either the dedicated ``tenant_console_enabled``
    flag or ``host_shell_enabled`` (a root shell on the host is strictly MORE
    powerful than a single VM's VNC console, so enabling it implies console
    access). Both default OFF → SAFE for a genuinely multi-tenant shared
    hypervisor, whose isolation still relies on per-VM attribution until an
    operator deliberately flattens it. A hypervisor bound to a DIFFERENT tenant
    is NEVER opened this way. Global Admin is handled by the callers (bypass)."""
    # Tenant admins only.
    if not is_tenant_admin(sess):
        return False
    # The tenant the hypervisor is bound to.
    try:
        spoke_tenant = hub.state.get_spoke_tenant(spoke_id) or ""
    except Exception:  # noqa: BLE001
        spoke_tenant = ""
    if spoke_tenant:
        # Bound host → only the OWNING tenant's admin (a different tenant is
        # denied; the own-tenant case is already allowed by
        # hypervisor_owned_by_caller, so this opt-in mainly covers unbound hosts).
        if not tenant_among(spoke_tenant, _session_tenants(sess)):
            return False
    # Is tenant console (or host shell) enabled for this hypervisor?
    try:
        hv = await hub.simulations_store.get_hypervisors_config(spoke_tenant) or {}
    except Exception:  # noqa: BLE001
        hv = {}
    return bool(hv.get("tenant_console_enabled") or hv.get("host_shell_enabled"))


def last_known_vm_record(hub, unique_id="", vmid=None, node="") -> dict:
    """Best-effort last-known ``{ips, tags, pool}`` for a VM from the ``pxmx_vms``
    warm cache — the same raw VM lists ``get_pxmx_vms`` writes on every live fetch.

    A running VM's guest-agent IP is only present in ``GET_VM_INFO`` while it's up;
    a STOPPED / guest-agent-silent VM reports no live IP, so the console/control
    gates (``vm_in_tenant_scope``) could not attribute — and denied — a subnet-
    owned VM the tenant plainly SEES in their list (which had annotated the VM's
    IP when it last ran). This recovers that last-known ip/tag so "if you can see
    it, you can console it" holds across a stop.

    SAFE (no cross-tenant leak): the returned ips/tags are still attributed against
    the CALLER's own prefixes/tags by the gate — a foreign VM's cached IP won't
    match the caller's prefixes, so this only ever recovers the caller's OWN VMs.
    Returns ``{}`` when nothing is cached. Never raises."""
    # Normalize the lookup keys.
    uid = str(unique_id or "").strip()
    want_vmid = str(vmid).strip() if vmid is not None else ""
    want_node = str(node or "").strip()
    ips: list = []
    tags: list = []
    pool = ""
    # The pxmx_vms warm cache.
    try:
        cache = getattr(hub, "warm_cache", {}).get("pxmx_vms", {}) or {}
    except Exception:  # noqa: BLE001
        return {}
    # Scan each cached VM list for the matching VM.
    for entry in cache.values():
        data = entry.get("data") if isinstance(entry, dict) else None
        vms = data.get("vms") if isinstance(data, dict) else (data if isinstance(data, list) else None)
        if not isinstance(vms, list):
            continue
        for vm in vms:
            if not isinstance(vm, dict):
                continue
            if uid:
                if str(vm.get("unique_id") or "").strip() != uid:
                    continue
            elif want_vmid:
                if str(vm.get("vmid") or "").strip() != want_vmid:
                    continue
                if want_node and str(vm.get("node") or "").strip() != want_node:
                    continue
            else:
                continue
            # Merge this VM's IPs, tags, and pool.
            for x in (vm.get("ips") or []):
                if x and x not in ips:
                    ips.append(x)
            for t in (vm.get("tags") or []):
                if t and t not in tags:
                    tags.append(t)
            pool = pool or (vm.get("pool") or "")
    # Nothing found: empty dict.
    if not ips and not tags and not pool:
        return {}
    return {"ips": ips, "tags": tags, "pool": pool}


def can_bind_spoke(hub, sess, spoke_id: str) -> bool:
    """May this session bind a NEW device/instance to ``spoke_id``?

    Global Admin → any spoke. A tenant-admin → ONLY a spoke assigned to one of
    their OWN tenants (strictly own — NOT the shared tenant; shared infra is
    managed by the shared-tenant / Global admin). Plain users → never (device/
    connection config is admin-tier). This is the gate for the tenant-scoped
    "Add Firewall / NAC / DNS / DHCP / IPAM / Network device" flows.
    """
    # Admin: any spoke; non-tenant-admins: none.
    if is_admin(sess):
        return True
    if not is_tenant_admin(sess):
        return False
    # Tenant admin: only a spoke bound to one of their tenants.
    try:
        spoke_tenant = hub.state.get_spoke_tenant(spoke_id) or ""
    except Exception:  # noqa: BLE001
        spoke_tenant = ""
    allowed = (sess or {}).get("user", {}).get("tenants") or []
    return tenant_among(spoke_tenant, allowed)



def check_tenant_access(sess, tenant_id: str) -> bool:
    """True if the session user may access ``tenant_id``.

    Admins access everything. A non-admin must have the tenant in their
    ``user.tenants`` list — deny by default. An empty/missing ``tenants``
    list means the user has NO tenant assignment (login derives
    ``tenant_id = tenants[0]``), not "sees all tenants": the previous
    ``not allowed or tenant_id in allowed`` let an unconfigured non-admin
    (e.g. one created without a tenant_id) pass the ``?tenant=`` gate for
    ANY tenant. This now matches the deny-by-default posture of
    :func:`effective_tenant`.
    """
    # No session denies; admin allows; others need the tenant in their list.
    if not sess:
        return False
    if is_admin(sess):
        return True
    allowed = sess.get("user", {}).get("tenants") or []
    # Exact on purpose, unlike tenant_among: this gates a CALLER-SUPPLIED
    # ?tenant= for the whole hub, and the routes behind it then read data
    # under the caller's spelling, much of it by exact key. A record's or
    # spoke's stored tenant is compared with tenant_among instead.
    return bool(allowed) and tenant_id in allowed


def resolve_tenant(sessions: dict, request: "Request", explicit: str = None) -> str | None:
    """Pick the tenant to scope a query to.

    Priority: explicit ?tenant= param > session user's assigned tenant_id > None
    (None lets get_tenant_scoping fall back to the hub's active_tenant).
    """
    # Explicit tenant wins, then the session's tenant.
    if explicit:
        return explicit
    sess = session_user(sessions, request)
    if sess:
        return sess.get("user", {}).get("tenant_id") or None
    return None


def effective_tenant(sessions: dict, request: "Request", explicit: str = None) -> str | None:
    """The tenant a query should scope to, with non-admin escape prevention.

    Admin → the explicit ``?tenant=`` param (None = no scope, sees all).
    Non-admin → ``explicit`` only if it's in their ``user.tenants`` allowed list
    (and the list is non-empty); otherwise their session ``tenant_id``. So a
    non-admin can switch among their own tenants but can never reach another
    tenant's data via a crafted ``?tenant=``.
    """
    return session_effective_tenant(session_user(sessions, request), explicit)


def session_effective_tenant(sess, explicit: str = None) -> str | None:
    """``effective_tenant`` for an already-resolved session."""
    # No session: no tenant. Admin: whatever was asked for.
    if not sess:
        return None
    if is_admin(sess):
        return explicit
    # Non-admin: the explicit tenant only if they own it, else their own.
    # A different capitalisation of an owned tenant resolves to the user's
    # own spelling of it, never the caller's, so exact-key lookups that
    # follow still hit.
    if explicit:
        allowed = sess.get("user", {}).get("tenants") or []
        if explicit in allowed:
            return explicit
        own = next((t for t in allowed if same_tenant(t, explicit)), None)
        if own:
            return own
    return sess.get("user", {}).get("tenant_id") or None


def request_effective_tenant(sess, request, explicit: str = None) -> str | None:
    """``session_effective_tenant`` with ``explicit`` defaulting to ``?tenant=``."""
    # Default the explicit tenant from the query string.
    if explicit is None:
        try:
            explicit = request.query_params.get("tenant")
        except Exception:  # noqa: BLE001
            explicit = None
    return session_effective_tenant(sess, explicit)


def acting_tenant(sessions: dict, request: "Request") -> str | None:
    """The tenant a WRITE that creates something should land in. Non-admin →
    the tenant picker's ``?tenant=`` when they own it, else their primary
    tenant (a multi-tenant user working in their second tenant must not have
    new objects filed under the first). Admin → unchanged
    :func:`resolve_tenant` behavior (their session tenant)."""
    # Non-admins use their selected tenant; admins use their session tenant.
    sess = session_user(sessions, request)
    if sess and not is_admin(sess):
        return effective_tenant(sessions, request, request.query_params.get("tenant"))
    return resolve_tenant(sessions, request, None)


def effective_tenant_slug(hub, sessions: dict, request: "Request", explicit: str = None) -> str | None:
    """NetBox tenant slug for the effective (selected) tenant, or None when the
    tenant is unbound to NetBox / unknown / unselected. None → callers treat as
    'no scope' (no-op).

    Routed through ``netbox_tenant_scope`` (not a raw ``netbox_tenant_slug``
    read) so the built-in Admin tenant's "default" NetBox-slug fallback
    applies here too — otherwise a caller scoping by the selected tenant would
    resolve Admin to "no scope" even though NetBox objects are stamped into
    its real "default" tenant (see ``netbox_tenant_scope``)."""
    # Selected tenant, mapped to its NetBox slug.
    tid = effective_tenant(sessions, request, explicit)
    if not tid:
        return None
    return netbox_tenant_scope(hub, tid).get("tenant")


# ── Prefix resolution ────────────────────────────────────────────────────────

def _hub_prefix_cache(hub):
    """Per-hub ``{netbox scope key: (prefixes, expires_at)}``, or None when
    the hub object can't hold one."""
    try:
        return vars(hub).setdefault("_tenant_prefix_cache", {})
    except TypeError:
        return None


def clear_prefix_cache(hub) -> None:
    """Drop cached tenant prefixes (call after a NetBox prefix write)."""
    cache = _hub_prefix_cache(hub)
    if cache is not None:
        cache.clear()
        vars(hub).get("_tenant_prefix_read_at", {}).clear()
        vars(hub).get("_tenant_prefix_unavailable", set()).clear()


def _live_read_newer_than_feed(hub, key) -> bool:
    """True when scope ``key``'s cached prefixes come from a live NetBox read
    (``fetch_tenant_prefixes``) newer than the NetBox cache feed's copy, or
    the feed's copy has no time. The feed keeps its old copy when a refresh
    fails, so it is not always the newer answer."""
    try:
        read_at = vars(hub).get("_tenant_prefix_read_at", {}).get(key)
    except TypeError:
        return False
    if not read_at:
        return False
    try:
        feed_at = hub.warm_last_fetched_at(_PREFIX_FEED_NS, key)
    except Exception:  # noqa: BLE001 - a hub without a warm cache
        feed_at = None
    return not feed_at or read_at > feed_at


# Warm-cache namespace persisting each NetBox scope's prefix VRFs, so the VRF
# cut of shared infrastructure holds right after a hub restart (a session can
# keep its cached prefixes across a restart without a NetBox fetch). An
# entry's time is the scope's last live read, which ``_scope_vrfs`` compares
# with the NetBox cache feed's copy.
_PREFIX_VRF_NS = "tenant_prefix_vrfs"

# Hub-cache namespace where the NetBox cache feed (``routes.netbox.nb_cache_feed``)
# keeps every hub tenant's prefix list, keyed by NetBox scope key. The feed
# refreshes each tenant in the background whether or not anyone is logged in,
# and caches only successful reads. Before the unified hub cache (dc0e1981)
# it was "nb_netbox_prefixes", whose old copies a hub may still hold, unrefreshed.
_PREFIX_FEED_NS = "nb_prefixes"


def _feed_prefix_rows(hub, key):
    """The prefix rows the NetBox cache feed last stored for scope ``key``, or
    None when the hub cache holds none."""
    try:
        data = unwrap_spoke(hub.warm_get(_PREFIX_FEED_NS, key))
    except Exception:  # noqa: BLE001 - a hub without a warm cache
        return None
    if isinstance(data, dict) and "data" in data and "prefixes" not in data:
        data = data["data"]
    rows = data.get("prefixes") if isinstance(data, dict) else None
    return rows if isinstance(rows, list) else None


def _note_prefix_vrfs(hub, key, rows) -> bool:
    """Remember the NetBox VRF id of each prefix row under scope ``key``
    (``{prefix: {vrf id}}``; "" is the global table). Rows without
    ``vrf_id`` (an older netbox spoke) leave the VRF unknown: VRF names
    need not be unique. Rows that carry no VRF at all keep what is already
    known rather than forgetting it. True when the rows named a VRF."""
    vrfs: Dict[str, set] = {}
    for p in rows or []:
        if not (isinstance(p, dict) and p.get("prefix") and "vrf_id" in p):
            continue
        vrf = str(p["vrf_id"] or "")
        # Key by the normalized prefix.
        try:
            net = str(ipaddress.ip_network(str(p["prefix"]), strict=False))
        except ValueError:
            continue
        vrfs.setdefault(net, set()).add(vrf)
    # Store them on the hub.
    if not vrfs:
        return False
    try:
        vars(hub).setdefault("_tenant_prefix_vrfs", {})[key] = vrfs
    except TypeError:
        return False
    return True


async def _persist_prefix_vrfs(hub, key) -> None:
    """Save scope ``key``'s known prefix VRFs with the hub cache; a forgotten
    scope (``_forget_prefix_vrfs``) empties the copy. Called after every live
    read that named VRFs, and saved even when nothing changed, because the
    save's time is what ``_scope_vrfs`` compares with the NetBox cache feed's
    copy: skipping an unchanged save let an older feed copy beat a newer read
    that found the VRFs an earlier read had saved. That is at most one save
    per scope per prefix-cache period (``_PREFIX_CACHE_TTL``, or sooner after
    a prefix change clears that cache), as the feed itself saves on every
    refresh, and the hub cache debounces the disk write.
    Best effort: a hub without a warm cache skips."""
    try:
        vrfs = vars(hub).get("_tenant_prefix_vrfs", {}).get(key)
        if vrfs is None:
            return
        await hub.warm_set(_PREFIX_VRF_NS, key, {p: sorted(v) for p, v in vrfs.items()})
    except Exception:  # noqa: BLE001 - persistence must never break a prefix read
        pass


async def _forget_prefix_vrfs(hub, key) -> None:
    """Forget scope ``key``'s prefix VRFs, and the copy saved with the hub
    cache: NetBox answered that the scope has no prefixes left, so it uses no
    VRF either. That saved answer is newer than the NetBox cache feed's copy,
    so ``_scope_vrfs`` counts it until the feed reads the scope again."""
    try:
        vars(hub).setdefault("_tenant_prefix_vrfs", {})[key] = {}
    except TypeError:
        return
    await _persist_prefix_vrfs(hub, key)


def _prefix_vrf_key(hub, tenant_id) -> str:
    """The scope key ``tenant_id``'s prefix VRFs are stored under, the same key
    ``fetch_tenant_prefixes`` caches by: its NetBox tenant slug, or
    ``group:<slug>`` for a tenant group."""
    scope = netbox_tenant_scope(hub, tenant_id)
    return scope.get("tenant") or ("group:" + str(scope.get("tenant_group")))


def tenant_prefix_vrfs(hub, tenant_id) -> Dict[str, set]:
    """``{prefix: {vrf ids}}`` last fetched for ``tenant_id`` by
    ``fetch_tenant_prefixes``, else the copy saved with the hub cache (warm
    after a restart); empty when unknown."""
    return _scope_prefix_vrfs(hub, _prefix_vrf_key(hub, tenant_id))


def _scope_prefix_vrfs(hub, key) -> Dict[str, set]:
    """``tenant_prefix_vrfs`` for a scope ``key`` (``_prefix_vrf_key``)."""
    try:
        store = vars(hub).setdefault("_tenant_prefix_vrfs", {})
    except TypeError:
        return {}
    # Cold start: load the saved copy once.
    if key not in store:
        try:
            saved = hub.warm_get(_PREFIX_VRF_NS, key)
        except Exception:  # noqa: BLE001 - a hub without a warm cache
            saved = None
        if isinstance(saved, dict):
            store[key] = {p: set(v) for p, v in saved.items() if isinstance(v, list)}
    return store.get(key) or {}


def _feed_invalidated(hub, key) -> bool:
    """True when the NetBox cache feed's copy of scope ``key``'s prefixes has
    been invalidated (``cache_refresh`` after a prefix write keeps the old
    rows, with no ``fetched_at``, until the refresh lands)."""
    try:
        return (hub.warm_get(_PREFIX_FEED_NS, key) is not None
                and not hub.warm_fetched_at(_PREFIX_FEED_NS, key))
    except Exception:  # noqa: BLE001 - a hub without a warm cache
        return False


def _read_vrfs_newer_than_feed(hub, key):
    """The VRF ids scope ``key``'s last live read (``fetch_tenant_prefixes``)
    saved with the hub cache, when that read is newer than the NetBox cache
    feed's copy of its prefixes; else None. The feed's copy wins a tie, and
    whenever either time is unknown. The saved copy is read rather than the
    in-memory one because a failed read fills the in-memory one from the
    feed's copy (``_from_warm``)."""
    try:
        saved = hub.warm_get(_PREFIX_VRF_NS, key)
        read_at = hub.warm_last_fetched_at(_PREFIX_VRF_NS, key)
        feed_at = hub.warm_last_fetched_at(_PREFIX_FEED_NS, key)
    except Exception:  # noqa: BLE001 - a hub without a warm cache
        return None
    if not (isinstance(saved, dict) and read_at and feed_at and read_at > feed_at):
        return None
    return {str(v) for vrfs in saved.values() if isinstance(vrfs, list) for v in vrfs}


def _scope_vrfs(hub, key) -> set:
    """The VRF ids scope ``key`` has prefixes in, from the newer of two
    copies: the NetBox cache feed's copy of its prefixes, which the feed
    refreshes for every tenant whether or not a page has asked about it (at
    most one feed cycle, 5 minutes, old), and the VRFs a live read
    (``fetch_tenant_prefixes``) last found. So NetBox answering that a tenant
    has no prefixes left, or that they moved to another VRF, counts from that
    read on, not from the feed's next copy (lm#1992). Without a feed copy, or
    when it carries no ``vrf_id`` (an older netbox spoke), the VRFs the hub
    last read count."""
    rows = _feed_prefix_rows(hub, key)
    if rows is not None:
        vrfs = {str(p["vrf_id"] or "") for p in rows
                if isinstance(p, dict) and p.get("prefix") and "vrf_id" in p}
        # An empty copy is NetBox answering "no prefixes": no VRFs either.
        if vrfs or not rows:
            newer = _read_vrfs_newer_than_feed(hub, key)
            return vrfs if newer is None else newer
    return set().union(*_scope_prefix_vrfs(hub, key).values())


# global_config key where a Global Admin names the common VRFs (System →
# Common VRFs, ``/admin/common-vrfs``): NetBox VRF ids as strings, the form
# ``_scope_vrfs`` compares. Empty or unset: ``_shared_vrfs`` infers them (lm#1992).
COMMON_VRF_SETTING = "common_vrf_ids"


def normalize_common_vrf_ids(value) -> List[str]:
    """``value`` as it is stored under ``COMMON_VRF_SETTING``: a list of NetBox VRF
    ids (whole numbers from 1, as numbers or digit strings), as strings,
    without duplicates, in numeric order. An empty list means "infer them".
    Raises ValueError on anything else, so a typo is refused rather than
    switching what every tenant sees on shared infrastructure."""
    if not isinstance(value, list):
        raise ValueError("must be a list of NetBox VRF ids")
    ids = set()
    for i, v in enumerate(value):
        # bool is an int (True would read as VRF 1); [0-9] keeps out the
        # non-ASCII digits str.isdigit() accepts.
        text = str(v).strip() if isinstance(v, (int, str)) and not isinstance(v, bool) else ""
        if not re.fullmatch(r"[0-9]{1,18}", text) or int(text) < 1:
            raise ValueError(f"entry {i + 1} is not a NetBox VRF id (a whole number from 1)")
        ids.add(str(int(text)))
    return sorted(ids, key=int)


def configured_common_vrfs(hub) -> set:
    """The common VRF ids a Global Admin named (``COMMON_VRF_SETTING``), or an
    empty set when none are named, which leaves ``_shared_vrfs`` to infer
    them. Read on every call, so a change applies at the next slice without a
    restart. Both routes that write the key store only
    ``normalize_common_vrf_ids`` output, so a value that fails it was edited
    by hand: it is ignored (the VRFs are inferred) rather than half-applied."""
    gc = _dict_attr(getattr(hub, "state", None), "system_state").get("global_config")
    value = gc.get(COMMON_VRF_SETTING) if isinstance(gc, dict) else None
    try:
        return set(normalize_common_vrf_ids(value or []))
    except ValueError:
        return set()


def _shared_vrfs(hub) -> set:
    """NetBox VRF ids that are common: shared infrastructure serves them just
    like the global table. The VRFs a Global Admin named
    (``configured_common_vrfs``) are exactly the common ones; when none are
    named, they are inferred: a VRF more than one tenant has prefixes in.

    For the inference, each NetBox tenant counts once (two hub tenants on one
    NetBox tenant share every prefix, so they are one user), and tenant groups
    don't count (their prefixes are their members'). A tenant's VRFs come from
    ``_scope_vrfs``: the newer of the NetBox cache feed's copy of its prefixes
    and the hub's last live read of them, so the answer does not depend on
    which tenants a page has read since the hub started, and a tenant NetBox
    says has no prefixes left stops counting from that read on
    (``fetch_tenant_prefixes``). Until a tenant has a feed copy, the VRFs the
    hub read for it count, including the copies saved with the hub cache. The
    inference counts any VRF two tenants use as shared, even one shared
    infrastructure does not serve (such as a VRF two tenants of one customer
    share); naming the common VRFs avoids that."""
    # A named list wins outright: a listed VRF one tenant uses is common, and
    # an unlisted VRF several tenants use is not.
    configured = configured_common_vrfs(hub)
    if configured:
        return configured
    # Otherwise infer them: the VRFs two or more NetBox tenants have prefixes in.
    users: Dict[str, set] = {}
    for tid in _scope_tenant_ids(hub):
        key = _prefix_vrf_key(hub, tid)
        for vrf in _scope_vrfs(hub, key):
            users.setdefault(vrf, set()).add(key)
    return {vrf for vrf, keys in users.items() if len(keys) > 1}


def _cached_vrf_names(hub) -> Dict[str, str]:
    """``{vrf id: name}`` for every NetBox VRF a tenant has a prefix in, from
    the NetBox cache feed's copies of the tenants' prefixes (each row carries
    its VRF's id and name). Read from the hub cache only, never from NetBox,
    so the Common VRFs card renders from the cache. A VRF no tenant has a
    prefix in is not listed: it changes no tenant's slice. Rows from an older
    netbox spoke carry no ``vrf_id`` and add nothing. A name is "" when no
    row named it."""
    names: Dict[str, str] = {}
    keys = dict.fromkeys(_prefix_vrf_key(hub, tid) for tid in _scope_tenant_ids(hub))
    for key in keys:
        for p in _feed_prefix_rows(hub, key) or []:
            vid = p.get("vrf_id") if isinstance(p, dict) else None
            if vid in (None, "") or isinstance(vid, bool):
                continue
            name = str(p.get("vrf") or "").strip()
            if name or str(vid) not in names:
                names[str(vid)] = name
    return names


def common_vrf_settings(hub) -> dict:
    """What the Common VRFs card shows (``GET /admin/common-vrfs``):
    ``vrf_ids``, the named VRFs ([] when inferred); ``mode``, "configured" or
    "automatic"; ``common``, the VRF ids common right now (named or inferred);
    and ``vrfs``, the VRFs to pick from as ``{id, name}``, by name. A named or
    common VRF the cache has no name for is still listed, with name "", so it
    can be unticked. Hub policy, the same for every tenant."""
    def by_id(vid):
        """Numeric order for VRF id strings (shorter first, then by text),
        without failing on one that is not a number."""
        return (len(vid), vid)

    named = sorted(configured_common_vrfs(hub), key=by_id)
    common = sorted(_shared_vrfs(hub) - {""}, key=by_id)
    names = _cached_vrf_names(hub)
    for vid in named + common:
        names.setdefault(vid, "")
    # Named VRFs A to Z, then the ones with no cached name.
    vrfs = sorted(({"id": vid, "name": name} for vid, name in names.items()),
                  key=lambda v: (not v["name"], v["name"].lower(), by_id(v["id"])))
    return {"vrf_ids": named, "mode": "configured" if named else "automatic",
            "common": common, "vrfs": vrfs}


def shared_slice_prefixes(hub, tenant_id, prefixes, module: str = "", spoke_id=None) -> list:
    """``prefixes`` with every prefix that lives only in the tenant's own NetBox
    VRF (one that is not common) removed, for slicing SHARED infrastructure (a
    shared firewall, Kea, Unbound, Proxmox, ClearPass, …) down to ``tenant_id``.

    Owner-directed: shared infrastructure serves the common routing domain,
    which is NetBox's global table or a common VRF (``_shared_vrfs``): one a
    Global Admin named in the hub config, else one several tenants share. A
    tenant that moves into its own VRF can no longer use it, even when its
    addresses overlap common ones; only NetBox stays shared. Without this, a VRF
    tenant's 10.x prefixes matched the shared firewall's rules for the same
    10.x addresses, and the tenant saw rules that were not its own. Every
    tenant can sit in a VRF: cutting every non-global VRF also cut the common
    VRF the shared DNS and DHCP serve, and emptied those views for every
    tenant, the Admin tenant included. ``netbox`` is exempt: NetBox scopes by
    its own tenant and VRF.

    A prefix whose VRF is unknown (older netbox spoke, never fetched) is
    kept, which is the behaviour before VRFs were read. Known VRFs are saved
    with the hub cache, so they hold right after a restart.

    ``spoke_id`` names the source when it is known: a tenant's own source
    (``source_owner_tenant``, e.g. its own ``dns_instances`` record on an
    unbound spoke) serves its VRF, so nothing is cut for it."""
    if module == "netbox" or not prefixes:
        return list(prefixes or [])
    if spoke_id and tenant_in(source_owner_tenant(hub, spoke_id), tenant_id):
        return list(prefixes)
    vrfs = tenant_prefix_vrfs(hub, tenant_id)
    if not vrfs:
        return list(prefixes)
    common = _shared_vrfs(hub) | {""}
    out = []
    for p in prefixes:
        try:
            known = vrfs.get(str(ipaddress.ip_network(str(p), strict=False)))
        except ValueError:
            known = None
        # Keep a prefix with an unknown VRF, or in the global table ("") or a
        # common VRF.
        if not known or known & common:
            out.append(p)
    return out


def _prefix_scope(hub, tenant_id):
    """``(cache key, NETBOX_GET_PREFIXES payload)`` of ``tenant_id``'s NetBox
    scope, or ``(None, None)`` when it has none."""
    scope = netbox_tenant_scope(hub, tenant_id)
    nb_slug = scope.get("tenant")
    if nb_slug:
        return nb_slug, {"tenant": nb_slug}
    # A tenant GROUP has no slug of its own: union its members' prefixes
    # via NetBox's tree-aware tenant_group filter.
    if not scope.get("tenant_group"):
        return None, None
    return "group:" + str(scope["tenant_group"]), {"tenant_group": scope["tenant_group"]}


def known_tenant_prefixes(hub, tenant_id):
    """``tenant_id``'s prefixes from what the hub already holds, without
    asking NetBox, for a page that must render from cache: the last
    ``fetch_tenant_prefixes`` answer while it is within its TTL, else the
    NetBox cache feed's copy (the feed re-reads every tenant's prefixes in
    the background every few minutes, logged in or not), else the expired
    answer. None when the hub holds none of these.

    The feed's copy is skipped when the expired answer is a newer live read
    (``_live_read_newer_than_feed``): a feed refresh that fails keeps its
    old copy, which must not bring back prefixes NetBox has since moved.
    It is also skipped, with None returned so the caller reads NetBox, in
    two cases:

    - A NetBox write through LM has invalidated it (``_feed_invalidated``).
      The feed keeps the old rows until its re-read lands, and a prefix
      just moved or removed must not be served from them.
    - The only record of a newer live read is the VRFs it saved with the
      hub cache (``_read_vrfs_newer_than_feed``). After a hub restart the
      in-memory answer and its read time are gone, but the saved VRFs show
      the feed's copy is older than what NetBox last said.

    Once that read has failed, its fallback is served as usual. Every live read that
    finds prefixes, or finds none, saves them (``_persist_prefix_vrfs``,
    ``_forget_prefix_vrfs``), so their time is the last live read's.

    Serving the feed's copy also records its VRFs (as ``fetch_tenant_prefixes``
    does when it falls back to that copy): ``shared_slice_prefixes`` reads
    them, so a prefix that moved into the tenant's own VRF is cut from this
    answer too, not only from the next live read's."""
    if not tenant_id:
        return []
    key, _payload = _prefix_scope(hub, tenant_id)
    if not key:
        return []
    # A fresh answer first, then the feed's copy, then an expired answer.
    cache = _hub_prefix_cache(hub)
    hit = cache.get(key) if cache is not None else None
    if hit and hit[1] > time.time():
        return list(hit[0])
    rows = _feed_prefix_rows(hub, key)
    if rows is None or (hit and _live_read_newer_than_feed(hub, key)):
        return list(hit[0]) if hit else None
    # A feed copy a write has invalidated (cache_refresh keeps the old rows
    # while the new ones load): after a NetBox prefix write the old prefixes
    # must not pass the map's digest, so let the caller ask NetBox.
    if _feed_invalidated(hub, key):
        return None
    # A saved live read newer than the feed's copy (say, from before a
    # restart): the feed's copy is stale, so let the caller ask NetBox. An
    # expired answer here is that ask's fallback after it failed (a live
    # answer would be newer than the feed), so serve it rather than make
    # every page read wait on a failing NetBox.
    if _read_vrfs_newer_than_feed(hub, key) is not None:
        return list(hit[0]) if hit else None
    _note_prefix_vrfs(hub, key, rows)
    return [p["prefix"] for p in rows if isinstance(p, dict) and p.get("prefix")]


def tenant_prefix_snapshot_available(hub, tenant_id) -> bool:
    """Distinguish a known empty scope from an unusable fallback."""
    key, _payload = _prefix_scope(hub, tenant_id)
    if not key:
        return False
    try:
        if key in vars(hub).get("_tenant_prefix_unavailable", set()):
            return False
    except TypeError:
        return False
    return known_tenant_prefixes(hub, tenant_id) is not None


async def fetch_tenant_prefixes(hub, tenant_id) -> list:
    """NetBox prefixes for an arbitrary tenant id (by slug), no admin no-op —
    the fetch shared by ``resolve_prefixes`` (session tenant) and
    ``resolve_prefixes_for_tenant`` (selected tenant). Empty when the tenant
    is unconfigured or the NetBox spoke is down.

    Cached per NetBox scope for ``_PREFIX_CACHE_TTL`` (``_PREFIX_FAIL_TTL``
    after a failure): the tenant filter on every cached list page calls this
    on every read, and a live NetBox round-trip each time made those pages
    slow (up to 30s when the spoke was busy)."""
    if not tenant_id:
        return []
    # Routed through netbox_tenant_scope (not a raw netbox_tenant_slug read) so
    # the built-in Admin tenant's "default" NetBox-slug fallback applies here
    # too — otherwise Admin's own NetBox-tenant-"default" prefixes never come
    # back, which starves attribute_by_prefix of them and silently drops (or
    # mis-attributes) Admin-tenant DHCP/ARP discoveries that land in NetBox
    # under the real "default" tenant (see netbox_tenant_scope).
    key, payload = _prefix_scope(hub, tenant_id)
    if not key:
        return []
    # Serve from the cache while fresh.
    cache = _hub_prefix_cache(hub)
    hit = cache.get(key) if cache is not None else None
    if hit and hit[1] > time.time():
        return list(hit[0])

    def _remember(prefixes, ttl, live=False, available=True):
        """Cache ``prefixes`` for ``ttl`` seconds and return them. ``live``
        marks NetBox's own answer, whose time ``known_tenant_prefixes``
        compares with the feed's copy; a fallback to that copy clears it."""
        if cache is not None:
            cache[key] = (list(prefixes), time.time() + ttl)
        try:
            read_at = vars(hub).setdefault("_tenant_prefix_read_at", {})
            unavailable = vars(hub).setdefault("_tenant_prefix_unavailable", set())
        except TypeError:
            return prefixes
        if available:
            unavailable.discard(key)
        else:
            unavailable.add(key)
        if live:
            read_at[key] = time.time()
        else:
            read_at.pop(key, None)
        return prefixes

    def _from_warm():
        """Last-known prefixes for this scope from the NetBox cache feed's
        copy (the cache the NetBox page uses), or [], so a restarting or
        unreachable spoke doesn't make a tenant look empty."""
        try:
            rows = _feed_prefix_rows(hub, key) or []
            _note_prefix_vrfs(hub, key, rows)
            return [p["prefix"] for p in rows if p.get("prefix")]
        except Exception:
            return []

    def _valid_rows(rows):
        """A missing or malformed row cannot establish complete ownership."""
        if not isinstance(rows, list):
            return False
        try:
            for row in rows:
                if not isinstance(row["prefix"], str):
                    return False
                ipaddress.ip_network(row["prefix"], strict=False)
        except (KeyError, TypeError, ValueError):
            return False
        return True

    def _warm_available():
        """Check that the fallback is a complete, usable prefix snapshot."""
        rows = _feed_prefix_rows(hub, key)
        return (_valid_rows(rows) and not _feed_invalidated(hub, key)
                and _read_vrfs_newer_than_feed(hub, key) is None)

    def _fallback():
        """Mark an absent or invalidated feed as unknown, not an empty scope."""
        return _remember(_from_warm(), _PREFIX_FAIL_TTL, available=_warm_available())

    # No NetBox spoke: use last-known prefixes.
    spoke_id = get_netbox_spoke(hub)
    if not spoke_id:
        logger.warning("fetch_tenant_prefixes tenant=%s: no connected NetBox spoke", tenant_id)
        try:
            unavailable = vars(hub).setdefault("_tenant_prefix_unavailable", set())
            if _warm_available():
                unavailable.discard(key)
            else:
                unavailable.add(key)
        except TypeError:
            pass
        return _from_warm()
    try:
        # Ask the spoke and pull out the prefix strings.
        result = await hub.request_response(spoke_id, "NETBOX_GET_PREFIXES", payload, timeout=30.0)
        data = unwrap_spoke(result)
        rows = data.get("prefixes", []) if isinstance(data, dict) else []
        out = [p["prefix"] for p in rows if p.get("prefix")]
        valid = (isinstance(data, dict) and str(data.get("status", "")).upper() == "SUCCESS"
                 and _valid_rows(rows))
        if out and not valid:
            if not data.get("status") and _valid_rows(rows):
                if _note_prefix_vrfs(hub, key, rows):
                    await _persist_prefix_vrfs(hub, key)
                return _remember(out, _PREFIX_FAIL_TTL, available=False)
            logger.warning("fetch_tenant_prefixes tenant=%s: invalid prefix response", tenant_id)
            return _fallback()
        # Save the VRFs only when this read named some: rows from an older
        # spoke would otherwise re-stamp what the hub knew from an older read
        # (or the feed's copy) as this read's answer.
        if out and _note_prefix_vrfs(hub, key, rows):
            await _persist_prefix_vrfs(hub, key)
        if not out:
            # A SUCCESS reply with an empty list is a tenant that simply has no
            # prefixes in NetBox — normal, so INFO. Anything else (error
            # envelope, malformed reply) stays a WARNING.
            ok_empty = (isinstance(data, dict)
                        and str(data.get("status", "")).upper() == "SUCCESS"
                        and data.get("prefixes") == [])
            (logger.info if ok_empty else logger.warning)(
                "fetch_tenant_prefixes tenant=%s payload=%s spoke=%s returned none (resp=%s)",
                tenant_id, payload, spoke_id, str(data)[:200])
            if ok_empty:
                # NetBox answered that the scope has no prefixes, so it uses
                # no VRF either: otherwise a tenant that removed its last
                # prefix from a shared VRF kept that VRF common for good. No
                # cached copy overrides that answer. The spoke turns every
                # NetBox failure into an ERROR envelope, so a failed read never
                # gets here and forgets nothing.
                await _forget_prefix_vrfs(hub, key)
                return _remember([], _PREFIX_CACHE_TTL, live=True)
            return _fallback()
        return _remember(out, _PREFIX_CACHE_TTL, live=True)
    # Request failed: last-known prefixes, retried sooner.
    except Exception as e:
        logger.warning(f"Failed to fetch prefixes for tenant '{tenant_id}': {e}")
        return _fallback()


def _scope_tenant_ids(hub) -> List[str]:
    """Every non-group tenant id, plus the built-in Admin tenant: the tenants
    whose NetBox prefixes own addresses (``_tenant_networks``) and share VRFs
    (``_shared_vrfs``)."""
    tenants = (getattr(hub.state, "tenant_state", None) or {}).get("tenants", {}) or {}
    tids = [str(tid) for tid, c in tenants.items()
            if not (isinstance(c, dict) and c.get("is_tenant_group"))]
    if ADMIN_TENANT_ID not in tids:
        # The built-in Admin tenant ("default") commonly has no explicit
        # record in tenant_state (it's synthesized for display in
        # /setup/tenants when absent — see get_tenants), but it can genuinely
        # own NetBox prefixes/IPs (stamped "default" by _enforce_body_tenant).
        # Without it in tids, Admin-owned prefixes are never fetched and any
        # DHCP/ARP discovery whose IP falls in one of them is wrongly dropped
        # or mis-attributed to another tenant's broader prefix.
        tids.append(ADMIN_TENANT_ID)
    return tids


class PrefixSnapshotUnavailable(Exception):
    """A complete tenant-prefix snapshot could not be obtained."""


async def _tenant_networks(hub, require_complete: bool = False) -> Dict[str, List[Any]]:
    """{tenant_id: [ip_network]} from each tenant's NetBox prefixes (tenant
    groups excluded; the built-in Admin tenant always included)."""
    tids = _scope_tenant_ids(hub)
    # Fetch every tenant's prefixes concurrently, at most 8 at a time.
    nets_by_tid: Dict[str, List[Any]] = {}
    if fetch_tenant_prefixes is not None and tids:
        sem = asyncio.Semaphore(8)

        async def _nets_for(tid: str):
            """Fetch one tenant's prefixes and parse them into networks; returns (tid, nets)."""
            async with sem:
                try:
                    prefs = await fetch_tenant_prefixes(hub, tid)
                except Exception as exc:
                    if require_complete:
                        raise PrefixSnapshotUnavailable(f"prefix fetch failed for {tid}") from exc
                    prefs = []
                if require_complete and not tenant_prefix_snapshot_available(hub, tid):
                    raise PrefixSnapshotUnavailable(f"prefix snapshot unavailable for {tid}")
                nets: List[Any] = []
                for p in prefs or []:
                    try:
                        nets.append(ipaddress.ip_network(str(p), strict=False))
                    except ValueError as exc:
                        if require_complete:
                            raise PrefixSnapshotUnavailable(f"invalid prefix for {tid}") from exc
                return tid, nets

        # Collect the results.
        for tid, nets in await asyncio.gather(*(_nets_for(tid) for tid in tids)):
            nets_by_tid[tid] = nets

    return nets_by_tid


def _prefix_owner(addr, nets_by_tid: Dict[str, List[Any]], hint: str = "") -> Optional[str]:
    """The tenant an address belongs to. Tenants overlap (one VRF each), so the
    tenant that SAW the address (``hint`` — the discovering spoke/agent's
    tenant) wins whenever one of its prefixes contains it. Otherwise the most
    specific containing prefix wins. A hint from a dedicated tenant is strict:
    its agent only sees its own VRF, so an address outside that tenant's
    prefixes is unattributed rather than given to another tenant. Admin/shared
    hints only break ties (their agents may see every tenant's space)."""
    # The hinted tenant, and every tenant with a prefix containing the address.
    hint_tid = next((t for t in nets_by_tid if same_tenant(t, hint)), None) if hint else None
    owners = [(net.prefixlen, tid) for tid, nets in nets_by_tid.items()
              for net in nets or [] if addr in net]
    # A dedicated tenant's hint is strict.
    if hint_tid and not tenant_is_shared(hint_tid) and not same_tenant(hint_tid, ADMIN_TENANT_ID):
        return hint_tid if any(tid == hint_tid for _, tid in owners) else None
    if not owners:
        return None
    # Otherwise the most specific prefix wins; the hint breaks ties.
    best_len = max(plen for plen, _ in owners)
    best = [tid for plen, tid in owners if plen == best_len]
    return hint_tid if hint_tid in best else best[0]


async def attribute_by_prefix(hub, records: List[Dict[str, Any]], require_complete: bool = False
                             ) -> Tuple[Dict[str, List[Dict[str, Any]]], int]:
    """Bucket records by tenant via IP prefix containment.

    Builds the tenant→networks map once per call (concurrent prefix fetch via
    ``fetch_tenant_prefixes``, bounded so hundreds of tenants don't stampede the
    netbox spoke), then assigns each record to its owner (``_prefix_owner``):
    the record's ``source_tenant_id`` (the tenant of the spoke/agent that
    discovered it) when that tenant owns a containing prefix, else the most
    specific containing prefix. A record with ``owner_tenant_id`` (discovered
    by a tenant-dedicated spoke, see ``spoke_owner_tenant``) goes to that
    tenant without any prefix check (an owner that names several stored
    legacy twins, and so neither, or a twin and a deleted twin, is dropped).
    Records with no IP, an unparseable IP, or an
    IP no tenant owns are ``dropped`` (counted) — keeps NetBox
    tenant-authoritative, no orphans. Returns ``({tenant_id: [records]},
    dropped_count)``.

    Extracted from ``FwDiscoverySyncMixin._fw_attribute`` so the firewall-
    discovery sync and the realtime NAC→IPAM reverse sync share one attribution
    path. ``records`` carry an ``ip`` field (anything else is opaque to this
    helper); the caller normalizes MACs etc.
    """
    # Build the tenant->networks map once.
    nets_by_tid = (await _tenant_networks(hub, require_complete=True) if require_complete
                   else await _tenant_networks(hub))
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    dropped = 0
    # Bucket each record by owner; count the ones without a valid IP or an owner.
    for rec in records:
        ip_s = (rec.get("ip") or "").split("/")[0].strip()
        if not ip_s:
            dropped += 1
            continue
        try:
            addr = ipaddress.ip_address(ip_s)
        except Exception:
            dropped += 1
            continue
        # A dedicated-spoke owner wins; otherwise attribute by prefix.
        owner = raw_tenant_id(rec.get("owner_tenant_id"))
        if owner:
            matched = next((t for t in nets_by_tid if same_tenant(t, owner)), None)
            if matched is None:
                # No prefixes were fetched for it: the stored id it names, else
                # its own spelling (an unknown tenant). One that names several
                # stored twins names neither and is dropped: bucketed under its
                # own spelling, get_tenant's strip fallback would find a twin
                # (" ACME" finds "ACME") and its replace=True push would delete
                # that twin's devices. A deleted twin's id (retired_twin_ids) is
                # dropped too; it would otherwise land in the survivor's bucket.
                try:
                    matched = match_tenant_id(owner, _scope_tenant_ids(hub), retired_twin_ids(
                        getattr(hub.state, "tenant_state", None))) or owner
                except ValueError:
                    matched = None
        else:
            matched = _prefix_owner(addr, nets_by_tid, str(rec.get("source_tenant_id") or ""))
        if matched:
            buckets.setdefault(matched, []).append(rec)
        else:
            dropped += 1
    return buckets, dropped


async def foreign_tenant_ips(hub, tenant_id, ips, own_vrf_only: bool = False) -> set:
    """The ``ips`` NetBox assigns to a tenant other than ``tenant_id`` (most
    specific prefix wins; on a tie — the same prefix in two tenants' VRFs —
    ``tenant_id`` keeps it). Unowned IPs, IPs of the shared tenant and, for a
    tenant group, IPs of its member tenants are not foreign. Empty when NetBox is unreachable.

    ``own_vrf_only`` is for a scan on the tenant's own agent, which reaches
    only the VRFs its tenant's prefixes are in: another tenant's prefix in a
    different VRF is an overlap the agent can't reach, so it is ignored. When
    either VRF is unknown the prefix still counts."""
    # Tenant networks, this tenant, and its group members.
    nets_by_tid = await _tenant_networks(hub)
    return foreign_ips_in_networks(hub, tenant_id, ips, nets_by_tid, own_vrf_only)


def foreign_ips_in_networks(hub, tenant_id, ips, nets_by_tid, own_vrf_only=False):
    """Apply the same ownership rules to a live or cache-only prefix snapshot."""
    mine = str(tenant_id or ADMIN_TENANT_ID)
    # A tenant group owns no prefixes itself; its member tenants' are its own.
    members = _GROUP_MEMBERS.get(_norm_tenant_id(mine), set())

    def _own(tid):
        """True if ``tid`` is this tenant or one of its group members."""
        return same_tenant(tid, mine) or _norm_tenant_id(tid) in members

    vrfs_by_tid = {tid: tenant_prefix_vrfs(hub, tid) for tid in nets_by_tid}
    own_vrfs = {v for tid, by_net in vrfs_by_tid.items() if _own(tid)
                for vs in by_net.values() for v in vs}
    own_vrfs |= {v for vs in tenant_prefix_vrfs(hub, mine).values() for v in vs}
    # Any own prefix with an unknown VRF makes ours unknown: use the ordinary filter.
    if any(str(net) not in vrfs_by_tid[tid] for tid, nets in nets_by_tid.items()
           if _own(tid) for net in nets):
        own_vrfs = set()

    def _counts(tid, net):
        """False for another tenant's prefix known to be outside our VRFs (own-agent scans)."""
        if not own_vrf_only or _own(tid):
            return True
        theirs = vrfs_by_tid[tid].get(str(net))
        return not (theirs and own_vrfs) or bool(theirs & own_vrfs)

    foreign = set()
    # For each IP, find the most specific owning tenant (ties go to us).
    for ip in ips:
        try:
            addr = ipaddress.ip_address(str(ip).split("/")[0].strip())
        except ValueError:
            continue
        best = None
        for tid, nets in nets_by_tid.items():
            for net in nets:
                if addr not in net or not _counts(tid, net):
                    continue
                if (best is None or net.prefixlen > best[1]
                        or (net.prefixlen == best[1] and _own(tid))):
                    best = (tid, net.prefixlen)
        # Owned by someone else and not shared: foreign.
        if best and not _own(best[0]) and not tenant_is_shared(best[0]):
            foreign.add(str(ip))
    return foreign


async def resolve_prefixes(hub, sess) -> list:
    """IP prefixes for the session user's tenant, NetBox-derived and
    session-cached (5 min). Admins and unconfigured tenants → ``[]`` (empty
    means "no filter"). Extracted from /auth/prefixes so the UI endpoint and the
    server-side filter share one source of truth.
    """
    # Admins get no filter; return the cached list while it's fresh.
    if not sess or is_admin(sess):
        return []
    cached = sess.get("prefixes")
    if cached is not None and sess.get("prefixes_at", 0) > time.time() - _PREFIX_CACHE_TTL:
        return cached or []
    # No tenant: cache and return empty.
    tenant_id = sess.get("user", {}).get("tenant_id")
    if not tenant_id:
        sess["prefixes"] = []
        sess["prefixes_at"] = time.time()
        return []
    # Fetch and cache on the session.
    prefixes = await fetch_tenant_prefixes(hub, tenant_id)
    sess["prefixes"] = prefixes
    sess["prefixes_at"] = time.time()
    return prefixes


async def resolve_prefixes_for_session_tenant(hub, sess, tenant_id) -> list:
    """Prefixes for ``tenant_id`` (an owned/selected tenant), cached PER TENANT
    on the session so a multi-tenant user switching tenants in the UI doesn't
    round-trip the NetBox spoke on every filtered request. Same 5-min TTL as
    :func:`resolve_prefixes`; a separate ``prefixes_by_tid`` map so the two
    caches never clobber each other. Empty for admins / unconfigured tenants.
    """
    # Per-tenant cache on the session.
    if not sess or is_admin(sess) or not tenant_id:
        return []
    cache = sess.setdefault("prefixes_by_tid", {})
    ent = cache.get(tenant_id)
    if ent is not None and ent[1] > time.time() - _PREFIX_CACHE_TTL:
        return ent[0] or []
    # Fetch and cache.
    prefixes = await fetch_tenant_prefixes(hub, tenant_id)
    cache[tenant_id] = (prefixes, time.time())
    return prefixes


async def resolve_owned_prefixes(hub, sess, shared: bool = False) -> list:
    """Prefixes across EVERY tenant the session user holds (``user.tenants``
    plus the primary ``tenant_id``). For WRITE gates: a user of several
    tenants may change records in any of them, not only their primary one.
    ``shared=True`` is for a write to shared infrastructure: each tenant's
    VRF-only prefixes are dropped (``shared_slice_prefixes``).
    Empty for admins / users with no tenant."""
    if not sess or is_admin(sess):
        return []
    # All the user's tenants, deduplicated.
    user = sess.get("user", {}) or {}
    tids = dict.fromkeys(t for t in (user.get("tenants") or []) + [user.get("tenant_id")] if t)
    out = []
    # Merge each tenant's prefixes.
    for tid in tids:
        prefixes = await resolve_prefixes_for_session_tenant(hub, sess, tid) or []
        if shared:
            prefixes = shared_slice_prefixes(hub, tid, prefixes)
        for p in prefixes:
            if p not in out:
                out.append(p)
    return out


async def resolve_prefixes_for_tenant(hub, tenant_id) -> list:
    """Prefixes for an explicit tenant id (selected tenant), used by the
    tenant-aware NAC filters so admins / multi-tenant users scope by the tenant
    they picked, not the session tenant."""
    return await fetch_tenant_prefixes(hub, tenant_id)


# ── Subnet filtering ──────────────────────────────────────────────────────────

def filter_enabled(hub, module: str) -> bool:
    """True if subnet filtering is enabled for ``module``."""
    return filter_config(hub).get(module, False)


async def filter_session(hub, sessions: dict, request: "Request", data, module: str, ip_fields,
                         spoke_id=None, spoke_of=None, shared_source: bool = False):
    """Apply server-side subnet filtering to ``data`` for ``module``.

    No-op for admins and for disabled modules. Otherwise drops items whose
    concrete IPs all fall outside the tenant's prefixes (see
    simulations/tenant_filter.py). A non-admin whose tenant has NO prefixes
    FAILS CLOSED (empty result): a tenant unconfigured for subnets sees
    nothing, not the whole fleet — the old "can't filter → show all" was a
    cross-tenant leak for such tenants.

    A non-admin with NO tenant assignment (``user.tenant_id`` absent — login
    derives it from ``tenants[0]``) is denied: returning the unfiltered
    fleet-wide set would be a cross-tenant bypass (the tenantless-bypass the
    ``?tenant=`` gate now also closes in :func:`check_tenant_access`). Such a
    user is unconfigured; admins still see everything.

    Prefixes are resolved for the request's EFFECTIVE tenant, not blindly the
    session-default (``tenants[0]``) one: a multi-tenant user who selects one of
    their OWN tenants via ``?tenant=`` must have the selected tenant's data
    filtered by THAT tenant's prefixes — otherwise switching tenant in the UI
    filters the selected tenant's items against the wrong prefix set and shows
    nothing (the IPAM/firewall "tenant sees empty after switching" symptom).
    :func:`effective_tenant` falls back to the session tenant for an absent or
    unowned selection, so a crafted ``?tenant=`` can never widen the filter —
    the cross-tenant backstop is preserved.

    ``shared_source`` is as in :func:`filter_tenant`: rows from shared
    infrastructure are kept only when no other tenant owns them more
    specifically (``_owned_rows``).
    """
    # Data merged from several spokes: filter each spoke's part separately.
    if spoke_of is not None:
        return await filter_by_source_spoke(
            hub, sessions, request, data, spoke_of,
            lambda d, sid=None: filter_session(hub, sessions, request, d, module, ip_fields,
                                               spoke_id=sid, shared_source=shared_source))
    # Dedicated-spoke data: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, None)
    if visible is not None:
        return data if visible else _empty_filter_result(data)
    # Admins, and disabled modules, see everything.
    sess = session_user(sessions, request)
    if not sess or is_admin(sess):
        return data
    if not filter_enabled(hub, module):
        return data
    # Non-admin with no tenant: nothing.
    if not sess.get("user", {}).get("tenant_id"):
        return [] if isinstance(data, list) else ({} if isinstance(data, dict) else data)
    # Filter by the effective tenant's prefixes; none means nothing.
    try:
        selected = request.query_params.get("tenant")
    except Exception:
        selected = None
    tid = effective_tenant(sessions, request, selected)
    if not tid:
        return _empty_filter_result(data)
    raw = await resolve_prefixes_for_session_tenant(hub, sess, tid)
    prefixes = shared_slice_prefixes(hub, tid, raw, module, spoke_id)
    if not prefixes:
        return _vrf_only_result(data, ip_fields) if raw else _empty_filter_result(data)
    out = filter_items_by_prefixes(data, prefixes, ip_fields)
    return await _owned_rows(hub, out, tid, prefixes, module, ip_fields, spoke_id, shared_source)


# In-process memo of per-firewall OPNsense alias maps, so the rules subnet
# filter doesn't pay an OPNSENSE_GET_ALIASES round-trip on every fetch. Keyed by
# (spoke_id, firewall_id); value is (fetched_at_monotonic, {name_lower: [nets]}).
# ~60s TTL. Best-effort: a miss/failure yields None → the matcher falls back to
# concrete-IP-only behavior (the legacy path).
_FW_ALIAS_TTL = 60.0
_FW_ALIAS_MEMO: dict = {}


async def _fw_alias_map(hub, firewall_id) -> "dict | None":
    """Best-effort OPNsense alias map for ``firewall_id`` (for the rules filter).

    Looks up the firewall's spoke, returns a memoized ``build_alias_map`` result
    or fetches ``OPNSENSE_GET_ALIASES`` and memoizes it. Returns ``None`` when
    the firewall/spoke is unavailable or the fetch fails — callers fall back to
    concrete-IP-only filtering. Never raises.
    """
    if not firewall_id:
        return None
    try:
        # Find the firewall and make sure its spoke is connected.
        firewalls = hub.state.system_state.get("global_config", {}).get("firewalls", []) or []
        fw = next((f for f in firewalls if isinstance(f, dict) and f.get("id") == firewall_id), None)
        if not fw:
            return None
        spoke_id = fw.get("spoke_id")
        if not spoke_id or hub._primary_key(spoke_id) not in getattr(hub, "active_connections", {}):
            return None
        # Serve from the memo while fresh.
        now = time.monotonic()
        memo = _FW_ALIAS_MEMO.get((spoke_id, firewall_id))
        if memo and (now - memo[0]) < _FW_ALIAS_TTL:
            return memo[1]
        # Fetch aliases from the spoke, build the map, and memoize it.
        result = await hub.request_response(spoke_id, "OPNSENSE_GET_ALIASES", {"firewall_id": firewall_id})
        data = unwrap_spoke(result)
        # OPNSENSE_GET_ALIASES → {status, data: [{name, type, content}, ...]}
        aliases = []
        if isinstance(data, dict):
            aliases = data.get("data") or []
        elif isinstance(data, list):
            aliases = data
        amap = build_alias_map(aliases)
        _FW_ALIAS_MEMO[(spoke_id, firewall_id)] = (now, amap)
        return amap
    except Exception as exc:  # noqa: BLE001
        logger.debug("fw alias map fetch failed for %s: %s", firewall_id, exc)
        return None


async def filter_fw(hub, sessions: dict, request: "Request", data, endpoint: str,
                           firewall_id=None, explicit_tenant=None, spoke_id=None):
    """Firewall-specific subnet filter: strict source/destination for ``rules``
    (with OPNsense alias resolution via ``_fw_alias_map``), field-based for
    nat/dns/interfaces/dhcp/aliases.

    Tenant-aware: when ``explicit_tenant`` resolves to a real tenant (an admin
    selecting a tenant via the switcher, or a multi-tenant user switching to an
    allowed one), scope by THAT tenant's prefixes — even for admins, who
    otherwise bypass. No explicit tenant → legacy session-tenant behavior
    (no-op for admins, session tenant for non-admins). Mirrors
    ``filter_tenant``. The ``firewall`` subnet-filter toggle gates both
    paths; an empty prefix list FAILS CLOSED (empty result) — a tenant with no
    prefixes sees nothing, not the whole fleet."""
    # Endpoint's filter spec.
    spec = _FW_FILTER_SPEC.get(endpoint)
    if not spec:
        return data  # health / unknown → no IP to filter on
    # Dedicated firewall/spoke: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, explicit_tenant,
                                   owner=firewall_owner_tenant(hub, firewall_id),
                                   firewall_id=firewall_id)
    if visible is not None:
        return data if visible else _empty_filter_result(data)
    # Prefixes for the selected tenant, or the session tenant (admins pass).
    mode, fields = spec
    tid = effective_tenant(sessions, request, explicit_tenant)
    if explicit_tenant and tid:
        if not filter_enabled(hub, "firewall"):
            return data
        raw = await resolve_prefixes_for_tenant(hub, tid)
        prefixes = shared_slice_prefixes(hub, tid, raw)
    else:
        sess = session_user(sessions, request)
        if not sess or is_admin(sess):
            return data
        if not filter_enabled(hub, "firewall"):
            return data
        raw = await resolve_prefixes(hub, sess)
        prefixes = shared_slice_prefixes(hub, _session_tenant_id(sess), raw)
    # Every prefix cut as own-VRF: no address matches, but category-tagged
    # records below are still the tenant's.
    vrf_only = bool(raw) and not prefixes
    # No prefixes: shared sees all, others see nothing.
    if not prefixes and not vrf_only:
        if tenant_is_shared(tid):
            return data
        return _empty_filter_result(data)
    if vrf_only and _find_list_slot(data)[0] is None:
        return _empty_filter_result(data)
    # OPNsense category attribution: for rules/nat/aliases, a record whose
    # `category` belongs to the tenant is shown regardless of subnet. The admin
    # may tag a record with the tenant's display name, slug, netbox slug, or id,
    # so accept any of those, case-insensitively.
    tenant_cat = None
    if endpoint in _FW_CATEGORY_ENDPOINTS and tid:
        t = hub.state.get_tenant(tid) or {}
        cats = [t.get("name"), t.get("slug"), t.get("netbox_tenant_slug"), tid]
        tenant_cat = sorted({str(c).strip() for c in cats if c}) or None
    # Log the pre-filter state.
    before = _list_len(data)
    logger.debug("DIAG filter_fw[%s] tid=%r enabled=%s prefixes=%d "
                   "items_before=%d mode=%s tenant_cat=%r", endpoint, tid, True,
                   len(prefixes), before, mode, tenant_cat)
    # Rules: source/destination match with alias resolution.
    if mode == "fw":
        alias_map = await _fw_alias_map(hub, firewall_id) if firewall_id else None
        out = filter_firewall_rules(data, prefixes, alias_map, tenant_category=tenant_cat,
                                    empty_keeps_all=not vrf_only)
        logger.debug("DIAG filter_fw[%s] filtered %d -> %d alias_map=%s",
                       endpoint, before, _list_len(out), bool(alias_map))
        return out
    # NAT port forwards are normally public-facing (source=any) with a target
    # that may be an alias/hostname rather than a bare IP, so a typical record
    # yields no concrete IP from any field. Under the default drop_no_ip=True
    # that collapsed the whole NAT tab to empty for tenant-scoped views
    # (regression from the 2026-06-29 NAT filter extension). Keep unattributable
    # NAT rules (drop_no_ip=False): an unresolved target leaks no internal IP,
    # and a rule whose concrete IP belongs to a *different* tenant is still
    # dropped by the has_concrete branch below. dhcp/dns/interfaces keep the
    # strict default (empty/stopped rows shouldn't leak across tenants).
    # A VRF-only tenant keeps only category-tagged NAT rows (nothing is its by address).
    drop_no_ip = endpoint != "nat" or vrf_only
    out = filter_items_by_prefixes(data, prefixes, fields, drop_no_ip=drop_no_ip,
                                   tenant_category=tenant_cat, empty_keeps_all=not vrf_only)
    if endpoint == "impair":
        out = _filter_impairments(out, prefixes)
    logger.debug("DIAG filter_fw[%s] filtered %d -> %d drop_no_ip=%s",
                   endpoint, before, _list_len(out), drop_no_ip)
    return out


def impairment_inside(item, prefixes) -> bool:
    """True when EVERY target of an impairment record lies inside one of
    ``prefixes``. The generic field filter keeps a record when ANY address
    matches, which would show (and let a tenant change) an impairment that also
    names another tenant's addresses. Alias targets are never inside: the hub
    cannot see what an alias holds."""
    if not isinstance(item, dict) or item.get("target_type") == "alias":
        return False
    targets = item.get("targets")
    if not isinstance(targets, list):
        targets = [item.get("target")]
    nets = _nets(prefixes)
    for text in targets:
        try:
            target = ipaddress.ip_network(str(text or "").strip(), strict=False)
        except ValueError:
            return False
        if not any(target.version == n.version and target.subnet_of(n) for n in nets):
            return False
    return bool(targets)


def _filter_impairments(data, prefixes):
    """``data`` with only the impairments wholly inside ``prefixes`` (a copy)."""
    container, key = _find_list_slot(data)
    if container is None:
        return data
    rows = container if key is None else container[key]
    kept = [r for r in rows if impairment_inside(r, prefixes)]
    return kept if key is None else _replace_slot(data, container, key, kept)


async def fw_rule_in_tenant_scope(hub, sess, endpoint: str, firewall_id, payload,
                                  spoke_id=None) -> bool:
    """CONSTRAINED-WRITE gate for a SHARED firewall. True iff ``payload`` (one
    rule / NAT / DNS / alias record being written) is attributable to ``sess``'s
    tenant by SUBNET — its source/destination (after server-side alias resolution)
    falls within the caller's tenant prefixes. Ignores the ``firewall`` display
    toggle (shared writes are always constrained).

    SECURITY — two things this must NOT do (both were bugs):
    * FAIL-CLOSED on empty prefixes. A tenant with no NetBox prefixes has nothing
      to attribute by, so it may NOT write to shared infra (return False). The
      filter primitives treat an empty prefix list as "no filter → keep
      everything", which would be allow-all here — so we must short-circuit.
    * DO NOT trust the payload's ``category``. On a WRITE the record is fully
      caller-supplied, so OPNsense-category attribution (sound for admin-tagged
      READS) is forgeable — a caller could tag a foreign-subnet rule with their
      own tenant name and pass. We pass ``tenant_category=None`` so attribution is
      strictly by subnet (alias_map is the firewall's own server-side map, not
      caller data). Endpoints with no IP spec (health/interfaces) → False."""
    # Endpoint's filter spec; none means deny.
    spec = _FW_FILTER_SPEC.get(endpoint)
    if not spec:
        return False
    # Dedicated firewall/spoke: ownership decides.
    owned = _owned_spoke_writable(hub, sess, spoke_id,
                                  owner=firewall_owner_tenant(hub, firewall_id),
                                  firewall_id=firewall_id)
    if owned is not None:
        return owned
    # Match the payload against all the caller's prefixes (no category trust).
    mode, fields = spec
    prefixes = await resolve_owned_prefixes(hub, sess, shared=True)
    if not prefixes:
        return False
    if mode == "fw":
        alias_map = await _fw_alias_map(hub, firewall_id) if firewall_id else None
        out = filter_firewall_rules([payload], prefixes, alias_map, tenant_category=None)
    else:
        out = filter_items_by_prefixes([payload], prefixes, fields,
                                       drop_no_ip=True, tenant_category=None)
        if endpoint == "impair":
            out = _filter_impairments(out, prefixes)
    return _list_len(out) > 0


async def vm_in_tenant_scope(hub, sess, vm_record, spoke_id=None) -> bool:
    """Toggle-INDEPENDENT VM ownership for CONTROL/console gates (start/stop/
    snapshot/backup/create/clone/VNC). True iff the VM is attributable to ANY of
    the caller's assigned tenants by TENANT TAG or by SUBNET (ips ∈ that tenant's
    prefixes).

    A tenant-admin may be assigned MULTIPLE tenants (``user.tenants``); the rest
    of the tenancy model authorizes across that whole list
    (``spoke_visible_to_session`` / ``read_scope`` / ``write_scope`` /
    ``check_tenant_access``). Scoping this gate to only the session's PRIMARY
    tenant (``tenant_id`` = ``tenants[0]``) denied console/control on a VM owned
    by any of the caller's OTHER tenants even though the VM list (which fails
    open when the display filter is off) still showed it — the reported
    "not authorized for this VM's tenant" on a VM the admin legitimately manages.
    So we check every assigned tenant and pass if the VM belongs to any.

    Unlike ``filter_tenant`` this:
      * ignores the ``hypervisor`` display toggle — control must NOT fail open when
        an operator disables the read filter;
      * does NOT count shared template pools as ownership (a tenant may clone FROM
        a template but must not control it) — ``template_pools=[]``;
      * FAIL-CLOSES: no assigned tenant attributes the VM (no matching tag AND no
        matching prefix across any tenant) → False. (filter_hypervisor_vms
        short-circuits to "keep all" on empty prefixes, so the tag path is checked
        directly and the no-prefix case denies rather than delegating to it.)
    """
    # Admin, then dedicated-spoke ownership.
    if is_admin(sess):
        return True
    owned = _owned_spoke_writable(hub, sess, spoke_id)
    if owned is not None:
        return owned
    # Caller's tenants, falling back to the primary tenant for a user whose
    # session predates the ``tenants`` list (login derives tenant_id from tenants[0]).
    tenant_ids = _session_tenants(sess)
    if not tenant_ids:
        return False
    # Match by tenant tag, then by subnet, for each tenant.
    vm_tags = {str(t).strip().lower() for t in (vm_record.get("tags") or [])}
    for tid in tenant_ids:
        tenant_tags = _tenant_tag_set(hub, tid) or set()
        if tenant_tags and (vm_tags & {str(t).strip().lower() for t in tenant_tags}):
            return True
        prefixes = shared_slice_prefixes(hub, tid, await resolve_prefixes_for_tenant(hub, tid))
        if not prefixes:
            continue
        out = filter_hypervisor_vms([vm_record], prefixes, template_pools=[],
                                    tenant_tags=tenant_tags)
        if _list_len(out) > 0:
            return True
    return False


async def record_in_tenant_scope(hub, sess, record, fields, spoke_id=None) -> bool:
    """CONSTRAINED-WRITE gate for a SHARED single-server module (DNS Unbound /
    DHCP Kea). True iff ``record``'s IP field(s) (``fields``, e.g. ["ip","value"]
    for DNS, ["ip"] for DHCP) fall within the caller's tenant prefixes — the SAME
    subnet attribution used to filter reads (``filter_items_by_prefixes``),
    ignoring the display toggle so shared writes are always constrained. Empty
    prefixes or a record with no concrete in-tenant IP → False (deny, safe): a
    tenant-admin may only add/edit/delete records whose address is in their own
    subnets (any of their tenants'); anything else is a Global-Admin action."""
    if not isinstance(record, dict):
        return False
    # Dedicated spoke: ownership decides; otherwise match the caller's prefixes.
    owned = _owned_spoke_writable(hub, sess, spoke_id)
    if owned is not None:
        return owned
    prefixes = await resolve_owned_prefixes(hub, sess, shared=True)
    if not prefixes:
        return False
    out = filter_items_by_prefixes([record], prefixes, fields, drop_no_ip=True)
    return _list_len(out) > 0


async def filter_nw(hub, sessions: dict, request: "Request", data, endpoint: str,
                    explicit_tenant=None, spoke_id=None):
    """Network Devices subnet filter: field-based on the concrete-IP columns of
    the MAC-table / ARP / interfaces views. Tenant-aware with the same contract
    as ``filter_fw`` — an explicit ``?tenant=`` scopes admins to that tenant's
    prefixes; no explicit tenant → legacy session-tenant behavior (no-op for
    admins, session tenant for non-admins). The ``nw`` subnet-filter toggle
    gates both paths; an empty prefix list FAILS CLOSED (empty result) — a
    tenant with no prefixes sees nothing, not the whole fleet.
    ``devices``/``info`` carry no tenant-IP list and pass through unfiltered.
    MAC/ARP use drop_no_ip=False (a MAC-only row leaks no cross-tenant IP);
    interfaces keep the strict default.
    """
    # Endpoint's filter spec.
    spec = _NW_FILTER_SPEC.get(endpoint)
    if not spec:
        return data  # devices / info / unknown → no IP to filter on
    # A logged-in reader acting as a tenant: the result depends only on that
    # tenant, so it is the same filter the pre-built topology uses.
    sess = session_user(sessions, request)
    tid = session_effective_tenant(sess, explicit_tenant) if explicit_tenant else None
    if sess and tid:
        return await filter_nw_for_tenant(hub, data, endpoint, tid, spoke_id)
    # Dedicated spoke: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, explicit_tenant)
    if visible is not None:
        return data if visible else _empty_filter_result(data)
    # Prefixes for the session tenant (admins pass).
    if not sess or is_admin(sess):
        return data
    if not filter_enabled(hub, "nw"):
        return data
    tid = effective_tenant(sessions, request, explicit_tenant)
    prefixes = shared_slice_prefixes(hub, _session_tenant_id(sess),
                                     await resolve_prefixes(hub, sess))
    return _nw_prefix_result(data, endpoint, spec, tid, prefixes)


async def filter_nw_for_tenant(hub, data, endpoint: str, tenant_id: str, spoke_id=None):
    """``filter_nw`` for a logged-in reader whose effective tenant is
    ``tenant_id``, without a request or session. Background jobs (the
    pre-built topology) use it: a stored request would outlive its session,
    and ``filter_nw`` with no session passes data through unfiltered."""
    # Endpoint's filter spec; no tenant fails closed.
    spec = _NW_FILTER_SPEC.get(endpoint)
    if not spec:
        return data
    if not tenant_id:
        return _empty_filter_result(data)
    # Dedicated spoke: all or nothing.
    visible = _spoke_visible_to_tenant(hub, spoke_id, tenant_id)
    if visible is not None:
        return data if visible else _empty_filter_result(data)
    # The tenant's prefixes, when the nw filter is on.
    if not filter_enabled(hub, "nw"):
        return data
    prefixes = shared_slice_prefixes(hub, tenant_id,
                                     await resolve_prefixes_for_tenant(hub, tenant_id))
    return _nw_prefix_result(data, endpoint, spec, tenant_id, prefixes)


async def nw_tenant_filter_state(hub, tenant_id: str, spoke_ids, *,
                                 known_only: bool = False) -> list:
    """Everything ``filter_nw_for_tenant`` decides on for ``tenant_id`` and
    data from ``spoke_ids`` (None for data with no spoke): the shared tenant,
    whether the nw filter is on, the tenant's prefixes and each spoke's
    visibility. Two equal states filter any data the same way, so a cached
    result filtered under one may be served under the other.

    ``known_only`` reads the prefixes the hub already holds
    (``known_tenant_prefixes``) instead of refreshing an expired copy from
    NetBox, so a page read never waits on NetBox; it fetches only when the
    hub holds none."""
    on = filter_enabled(hub, "nw")
    raw = None
    if on and tenant_id and known_only:
        raw = known_tenant_prefixes(hub, tenant_id)
    if on and tenant_id and raw is None:
        raw = await resolve_prefixes_for_tenant(hub, tenant_id)
    prefixes = shared_slice_prefixes(hub, tenant_id, raw) if on and tenant_id else []
    return [shared_tenant_id() or "", on,
            sorted(str(p) for p in prefixes),
            [[s or "", _spoke_visible_to_tenant(hub, s, tenant_id) if tenant_id else None]
             for s in spoke_ids]]


def _nw_prefix_result(data, endpoint, spec, tid, prefixes):
    """The tail of the nw filter: keep the rows inside ``prefixes``."""
    _mode, fields = spec
    # No prefixes: shared sees all, others see nothing.
    if not prefixes:
        if tenant_is_shared(tid):
            return data
        return _empty_filter_result(data)
    # MAC-style views keep rows with no IP.
    drop_no_ip = endpoint not in ("macs", "arp", "endpoints")
    before = _list_len(data)
    out = filter_items_by_prefixes(data, prefixes, fields, drop_no_ip=drop_no_ip)
    logger.debug("DIAG filter_nw[%s] tid=%r prefixes=%d filtered %d -> %d "
                   "drop_no_ip=%s", endpoint, tid, len(prefixes), before,
                   _list_len(out), drop_no_ip)
    return out


async def gate_record(hub, sessions: dict, request: "Request", record, module: str, ip_fields,
                      spoke_id=None):
    """Gate a single-record endpoint (e.g. CPPM device-enrich): return the record
    if it may be shown, else ``None``. No-op for admins / disabled modules. A
    non-admin whose tenant has no prefixes FAILS CLOSED (``None``): a tenant
    unconfigured for subnets may not enrich a foreign device's record."""
    # Dedicated spoke: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, None)
    if visible is not None:
        return record if visible else None
    # Admins and disabled modules pass; otherwise match the session prefixes.
    sess = session_user(sessions, request)
    if not sess or is_admin(sess):
        return record
    if not filter_enabled(hub, module):
        return record
    tid = _session_tenant_id(sess)
    raw = await resolve_prefixes(hub, sess)
    prefixes = shared_slice_prefixes(hub, tid, raw, module, spoke_id)
    if not prefixes:
        return _vrf_only_record(record) if raw else None
    return await _owned_record(hub, filter_record_by_prefixes(record, prefixes, ip_fields),
                               tid, prefixes, module, ip_fields, spoke_id)


def _vrf_only_record(record):
    """Single-record twin of ``_vrf_only_result``: a tenant whose prefixes are
    all in its own VRF still sees a record from its own data source
    (``OWN_SOURCE_MARKER``); anything else is ``None``."""
    return record if isinstance(record, dict) and record.get(OWN_SOURCE_MARKER) else None


def _list_len(data) -> int:
    """Best-effort record count of a spoke envelope (for DIAG logging)."""
    # Locate the record list.
    container, key = _find_list_slot(data)
    if container is None:
        return -1
    lst = container if key is None else container[key]
    return len(lst) if isinstance(lst, list) else -1


def _vrf_only_result(data, ip_fields):
    """Read result for a tenant whose prefixes are all in its own VRF (so none
    match shared infrastructure): no subnet matches, but rows from the tenant's
    own data source (``OWN_SOURCE_MARKER``, e.g. its own ClearPass merged into a
    shared list) are still shown. Data with no record list fails closed."""
    container, _key = _find_list_slot(data)
    if container is None:
        return _empty_filter_result(data)
    return filter_items_by_prefixes(data, [], ip_fields, empty_keeps_all=False)


def _empty_filter_result(data):
    """Fail-closed empty for a subnet-filtered READ — the shape a tenant with NO
    NetBox prefixes sees: a NEW envelope of the same shape as ``data`` with its
    record list emptied (so the UI's envelope contract — status/wrappers — is
    preserved). A bare list → ``[]``; a dict envelope → a shallow copy with the
    record list set to ``[]``; a non-list/non-dict → returned unchanged. The
    caller's original ``data`` is NOT mutated (it may be a cached envelope
    shared across requests — emptying it in place would corrupt the cache for
    everyone).

    A non-admin (or an admin acting-as a tenant via ``?tenant=``) whose tenant
    has no prefixes sees NOTHING in a subnet-filtered module, not the whole
    fleet — the old ``return data`` fail-open was a cross-tenant leak for
    unconfigured tenants. This mirrors the FAIL-CLOSED semantics the
    write/control gates (``vm_in_tenant_scope`` / ``fw_rule_in_tenant_scope`` /
    ``record_in_tenant_scope``) already use on empty prefixes. Note: a
    transient NetBox outage can also yield an empty prefix list; the session
    prefix cache (``_PREFIX_CACHE_TTL``) mitigates this for established
    sessions, and fail-closed is the safe default regardless."""
    # Locate the record list inside the envelope.
    container, key = _find_list_slot(data)
    if container is None:
        return [] if isinstance(data, list) else ({} if isinstance(data, dict) else data)
    if key is None:
        return []                      # bare list → new empty list
    if container is data:
        out = dict(data)               # shallow copy, preserve wrapper fields
        out[key] = []
        return out
    # container is nested one level inside data (e.g. data["payload"]["data"]):
    # shallow-copy the outer dict + the container dict, then empty the list.
    if isinstance(data, dict):
        for k, v in data.items():
            if v is container and isinstance(v, dict):
                out = dict(data)
                inner = dict(v)
                inner[key] = []
                out[k] = inner
                return out
    # Deeper nesting (not seen in practice): deepcopy + empty the list.
    import copy
    out = copy.deepcopy(data)
    c2, k2 = _find_list_slot(out)
    if c2 is not None and k2 is not None:
        if c2 is out:
            out = dict(out); out[k2] = []
        else:
            c2[k2] = []
    return out


def _template_pools(hub) -> list:
    """Configured Proxmox template pool names (VMs in these pools are visible to
    ALL tenants). Read from ``global_config.pxmx_template_pools`` (list) or
    ``pxmx_template_pool`` (string / comma-separated). Defaults to
    ``["Templates", "Template"]`` (case-insensitive match covers 'templates').
    """
    # Configured pools (list or comma-separated string), else the defaults.
    gc = hub.state.system_state.get("global_config", {}) or {}
    pools = gc.get("pxmx_template_pools")
    if pools is None:
        pools = gc.get("pxmx_template_pool")
    if not pools:
        return ["Templates", "Template"]
    if isinstance(pools, str):
        return [p.strip() for p in pools.split(",") if p.strip()]
    if isinstance(pools, list):
        return [str(p).strip() for p in pools if str(p).strip()]
    return []


def _tenant_tag_set(hub, tid) -> set:
    """Lowercased set of identifiers a VM's Proxmox tag can match to count as
    'tagged for this tenant': the tenant id, display name, slug, netbox slug,
    and proxmox_tag (the per-tenant hypervisor scope)."""
    # Tenant record identifiers, lowercased.
    t = hub.state.get_tenant(tid) or {}
    return {str(x).strip().lower() for x in
            [tid, t.get("name"), t.get("slug"), t.get("netbox_tenant_slug"), t.get("proxmox_tag")]
            if x}


# Modules whose rows reach the IP filter only from infrastructure several
# tenants share. NAC: a tenant's own ClearPass is a dedicated spoke, shown all
# or nothing (``_owned_spoke_visible``), or its rows carry OWN_SOURCE_MARKER in
# a merged list, so every other NAC row is from the shared ClearPass.
_SHARED_SOURCE_MODULES = frozenset({"nac"})


async def _served_networks(hub, module: str, spoke_id=None) -> List[Any]:
    """Every tenant's NetBox networks that shared infrastructure serves: the
    global table and the common VRFs (``shared_slice_prefixes``).

    These decide who owns a shared source's row (``_keep_owned_items``). A
    prefix in a tenant's own VRF is a routing domain the shared source does
    not serve, so it must not claim the source's rows: DXP's own-VRF /24s
    inside RA's common 172.16.0.0/16 would otherwise hide RA's rows there.
    The shared tenant's prefixes don't count either: shared infrastructure is
    visible to every tenant (as in ``foreign_tenant_ips``)."""
    served: List[Any] = []
    for tid, nets in (await _tenant_networks(hub)).items():
        if tenant_is_shared(tid):
            continue
        # Keep the networks this tenant's VRF cut leaves.
        kept = set(shared_slice_prefixes(hub, tid, [str(n) for n in nets], module, spoke_id))
        served.extend(n for n in nets if str(n) in kept)
    return served


def _keep_owned_items(data, prefixes, served, ip_fields):
    """Keep the records the viewing tenant owns on a shared source: one of the
    record's addresses is in the tenant's ``prefixes`` and no ``served``
    network holding it is more specific (the most-specific rule the syncs use,
    ``_prefix_owner``). A tie, such as two hub tenants on one NetBox tenant,
    keeps the record for both. Records from the tenant's own source
    (``OWN_SOURCE_MARKER``) are always kept. A CIDR record (a DHCP subnet)
    counts by its network address."""
    # Locate the record list.
    container, key = _find_list_slot(data)
    if container is None:
        return data
    mine = _nets(prefixes)
    verdicts: Dict[Any, bool] = {}  # per address: rows repeat the same addresses

    def longest(addr, nets) -> int:
        """Length of the most specific network in ``nets`` holding ``addr``, else -1."""
        return max((n.prefixlen for n in nets if addr in n), default=-1)

    def ours(addr) -> bool:
        """True if one of our prefixes holds ``addr`` and no served network is more specific."""
        if addr not in verdicts:
            own = longest(addr, mine)
            verdicts[addr] = own >= 0 and own >= longest(addr, served)
        return verdicts[addr]

    def owned(item) -> bool:
        """True if the item is from our own source or one of its addresses is ours (non-dicts pass)."""
        if not isinstance(item, dict) or item.get(OWN_SOURCE_MARKER):
            return True
        for f in ip_fields:
            for a in extract_addrs(item.get(f)) or []:
                try:
                    addr = ipaddress.ip_network(a, strict=False).network_address
                except ValueError:
                    continue
                if ours(addr):
                    return True
        return False

    # Keep owned items and put them back into the envelope.
    lst = container if key is None else container[key]
    kept = [i for i in lst if owned(i)]
    return kept if key is None else _replace_slot(data, container, key, kept)


async def _owned_rows(hub, data, tid, prefixes, module: str, ip_fields,
                      spoke_id=None, shared_source: bool = False):
    """``data``, already cut to ``tid``'s ``prefixes``, narrowed to the rows
    ``tid`` owns when it comes from shared infrastructure (``shared_source``,
    or a module in ``_SHARED_SOURCE_MODULES``).

    Tenants' common prefixes can nest: with A on 10.0.0.0/8 and B on
    10.1.0.0/16, the shared source's rows in 10.1.x are B's, yet plain
    containment shows them to A as well. The shared tenant is not narrowed:
    it sees shared infrastructure as a whole."""
    if not (shared_source or module in _SHARED_SOURCE_MODULES) or tenant_is_shared(tid):
        return data
    # Nothing to narrow: skip the prefix reads.
    if _list_len(data) <= 0:
        return data
    served = await _served_networks(hub, module, spoke_id)
    return _keep_owned_items(data, prefixes, served, ip_fields)


async def _owned_record(hub, record, tid, prefixes, module: str, ip_fields, spoke_id=None):
    """Single-record twin of ``_owned_rows``: ``record``, or None when another
    tenant owns it on the shared source."""
    if not isinstance(record, dict):
        return record
    kept = await _owned_rows(hub, [record], tid, prefixes, module, ip_fields, spoke_id)
    return record if kept else None


async def filter_tenant(hub, sessions: dict, request: "Request", data, module: str, ip_fields,
                         explicit_tenant: str = None, shared_source: bool = False,
                         spoke_id=None, spoke_of=None):
    """Tenant-aware filter (renamed from ``filter_session_tenant`` — it filters a
    tenant's data by subnet plus module-specific overrides, not just subnet).

    When ``explicit_tenant`` resolves to a real tenant (an admin selecting a
    tenant, or a multi-tenant user switching to an allowed one), scope by THAT
    tenant's prefixes — even for admins, who otherwise bypass the filter. No
    explicit tenant → delegate to the legacy session-tenant ``filter_session``
    (no-op for admins with nothing selected, preserving backward compatibility).

    The ``hypervisor`` module uses ``filter_hypervisor_vms`` with two overrides
    on top of the subnet match: VMs in a configured template pool are visible to
    ALL tenants (shared templates), and VMs whose Proxmox tag matches the tenant
    are shown to that tenant regardless of subnet.

    ``shared_source`` marks data from a server shared by every tenant (the
    shared Kea); NAC data always is (``_SHARED_SOURCE_MODULES``). Tenants'
    common prefixes can nest, so a tenant with a broad container would
    otherwise match everyone's records; there a record is kept only when no
    other tenant has a more specific prefix the shared source serves for it
    (``_owned_rows``).

    ``spoke_id`` (here and on the other read filters) names the source spoke:
    data from a tenant-dedicated spoke is its tenant's whole, never IP
    filtered — shown to that tenant (or a group containing it), hidden from
    others (``_owned_spoke_visible``). ``spoke_of(item)`` does the same per
    item of a list aggregated across spokes (``filter_by_source_spoke``).
    """
    # Data merged from several spokes: filter per source spoke.
    if spoke_of is not None:
        return await filter_by_source_spoke(
            hub, sessions, request, data, spoke_of,
            lambda d, sid=None: filter_tenant(hub, sessions, request, d, module, ip_fields,
                                              explicit_tenant, shared_source, spoke_id=sid),
            explicit_tenant)
    # Dedicated-spoke data: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, explicit_tenant)
    if visible is not None:
        return data if visible else _empty_filter_result(data)
    # Explicit tenant selected: scope by its prefixes, even for admins.
    tid = effective_tenant(sessions, request, explicit_tenant)
    if explicit_tenant and tid:
        enabled = filter_enabled(hub, module)
        raw = await resolve_prefixes_for_tenant(hub, tid) if enabled else []
        prefixes = shared_slice_prefixes(hub, tid, raw, module, spoke_id)
        # Every prefix is in the tenant's own VRF: no subnet matches shared infra.
        vrf_only = bool(raw) and not prefixes
        before = _list_len(data)
        # DIAG: pinpoints where the admin-switcher filter diverges. Remove once
        # the cross-tenant leak is resolved.
        logger.debug("DIAG filter_tenant[%s] explicit=%r tid=%r enabled=%s "
                       "prefixes=%d items_before=%d ip_fields=%s", module, explicit_tenant,
                       tid, enabled, len(prefixes), before, ip_fields)
        if not enabled:
            return data          # subnet filter toggled OFF for this module → show all
        if not prefixes and not (vrf_only and module == "hypervisor"):
            # Hypervisor attributes by tenant TAG + template pool too, so a
            # no-prefix tenant may still own tag-attributed VMs — don't blank
            # it (filter_hypervisor_vms applies those overrides). The SHARED
            # tenant represents shared infrastructure (unbound / shared across
            # tenants) — when no explicit prefixes are scoped to it in NetBox,
            # show shared infrastructure rather than blanking the view.
            # Every other (purely subnet-filtered private) module FAILS CLOSED:
            # a tenant with no prefixes sees nothing, not the whole fleet.
            if module == "hypervisor" or tenant_is_shared(tid):
                return data
            return _vrf_only_result(data, ip_fields) if vrf_only else _empty_filter_result(data)
        # Apply the module's filter.
        if module == "hypervisor":
            # A VRF-only tenant keeps just its tagged and template-pool VMs.
            out = filter_hypervisor_vms(data, prefixes,
                                        template_pools=_template_pools(hub),
                                        tenant_tags=_tenant_tag_set(hub, tid),
                                        empty_keeps_all=not vrf_only)
        else:
            out = filter_items_by_prefixes(data, prefixes, ip_fields)
            out = await _owned_rows(hub, out, tid, prefixes, module, ip_fields,
                                    spoke_id, shared_source)
        logger.debug("DIAG filter_tenant[%s] filtered %d -> %d prefixes=%s",
                       module, before, _list_len(out), prefixes)
        return out
    # Hypervisor with no explicit tenant: still apply the template-pool + tag
    # overrides for the session tenant (non-admin). Admins with no selected
    # tenant bypass (see all); a session tenant scopes by its own prefixes.
    if module == "hypervisor":
        sess = session_user(sessions, request)
        scope_tid = sess.get("user", {}).get("tenant_id") if sess and not is_admin(sess) else None
        if not scope_tid or not filter_enabled(hub, "hypervisor"):
            return data
        raw = await resolve_prefixes_for_tenant(hub, scope_tid)
        prefixes = shared_slice_prefixes(hub, scope_tid, raw, module, spoke_id)
        vrf_only = bool(raw) and not prefixes
        if not prefixes and not vrf_only:
            return data
        return filter_hypervisor_vms(data, prefixes,
                                     template_pools=_template_pools(hub),
                                     tenant_tags=_tenant_tag_set(hub, scope_tid),
                                     empty_keeps_all=False)
    logger.debug("DIAG filter_tenant[%s] FALLBACK legacy (explicit=%r tid=%r) "
                   "-> admin-bypass/no-op path", module, explicit_tenant, tid)
    return await filter_session(hub, sessions, request, data, module, ip_fields,
                                spoke_id=spoke_id, shared_source=shared_source)


async def gate_record_tenant(hub, sessions: dict, request: "Request", record, module: str, ip_fields,
                                    explicit_tenant: str = None, spoke_id=None):
    """Tenant-aware single-record gate (device-enrich). Returns ``record`` if its
    IP is in the selected tenant's prefixes, else ``None``; no explicit tenant →
    legacy ``gate_record`` (no-op for admins)."""
    # Dedicated spoke: all or nothing.
    visible = _owned_spoke_visible(hub, sessions, request, spoke_id, explicit_tenant)
    if visible is not None:
        return record if visible else None
    # Explicit tenant: check against its prefixes; otherwise the legacy gate.
    tid = effective_tenant(sessions, request, explicit_tenant)
    if explicit_tenant and tid:
        if not filter_enabled(hub, module):
            return record
        raw = await resolve_prefixes_for_tenant(hub, tid)
        prefixes = shared_slice_prefixes(hub, tid, raw, module, spoke_id)
        if not prefixes:
            # FAIL-CLOSED: a no-prefix tenant sees no foreign record.
            return _vrf_only_record(record) if raw else None
        return await _owned_record(hub, filter_record_by_prefixes(record, prefixes, ip_fields),
                                   tid, prefixes, module, ip_fields, spoke_id)
    return await gate_record(hub, sessions, request, record, module, ip_fields,
                             spoke_id=spoke_id)

async def filter_by_source_spoke(hub, sessions: dict, request: "Request", data, spoke_of, ip_filter,
                                 explicit_tenant: str = None):
    """The dedicated-spoke rule for a list aggregated across spokes. Each item's
    source spoke is ``spoke_of(item)``: an item from a tenant-dedicated spoke is
    kept whole or dropped (``_owned_spoke_visible``); the rest go through
    ``await ip_filter(part, spoke_id)``, the usual IP/prefix filter, one source
    spoke at a time: the spoke id lets the filter see a tenant's own instance
    on an unbound spoke (``source_owner_tenant``) as the tenant's own, not cut
    like shared data. Order is preserved."""
    # Locate the record list; without one, just IP-filter.
    container, key = _find_list_slot(data)
    if container is None:
        return await ip_filter(data)
    # Sort items into dedicated-visible, dedicated-hidden, and the rest (by source spoke).
    lst = container if key is None else container[key]
    verdict: Dict[Any, Optional[bool]] = {}
    owned: set = set()
    rest: Dict[Any, list] = {}
    for item in lst:
        sid = spoke_of(item) if isinstance(item, dict) else None
        if sid not in verdict:
            verdict[sid] = _owned_spoke_visible(hub, sessions, request, sid, explicit_tenant)
        if verdict[sid] is None:
            rest.setdefault(sid, []).append(item)
        elif verdict[sid]:
            owned.add(id(item))
    # All from one shared spoke: plain IP filter.
    if len(rest) <= 1 and sum(len(part) for part in rest.values()) == len(lst):
        return await ip_filter(data, next(iter(rest), None))
    # IP-filter each spoke's items, then merge back in original order.
    kept = set(owned)
    for sid, part in rest.items():
        out = await ip_filter(part if key is None else _replace_slot(data, container, key, part), sid)
        c2, k2 = _find_list_slot(out)
        kept |= {id(i) for i in ((c2 if k2 is None else c2[k2]) if c2 is not None else [])}
    merged = [i for i in lst if id(i) in kept]
    return merged if key is None else _replace_slot(data, container, key, merged)
