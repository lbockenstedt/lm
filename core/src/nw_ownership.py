"""Fail-closed tenant ownership for hosts a shared NW agent discovers.

``access._prefix_owner`` picks a winner when tenants overlap and treats an
unreadable tenant as owning nothing. That is right for a dedicated agent, but a
shared agent files devices into other tenants, so here an address has an owner
only when IPAM proves exactly one.
"""
import copy
from dataclasses import dataclass
import ipaddress
import time

import access
import nw_exclusions


def _scopes(hub):
    """Capture current tenant identities and NetBox bindings, excluding groups."""
    return tuple(sorted(((tid, access._prefix_scope(hub, tid)[0] or "")
                         for tid in access._scope_tenant_ids(hub))))


async def _netbox_slugs(hub):
    """Every tenant slug NetBox holds right now.

    NetBox rejects a prefix query for a slug it doesn't know, which looks the
    same as an outage. This list tells the two apart.
    """
    spoke_id = access.get_netbox_spoke(hub)
    if not spoke_id:
        raise access.PrefixSnapshotUnavailable("no connected NetBox spoke")
    try:
        reply = access.unwrap_spoke(await hub.request_response(
            spoke_id, "NETBOX_GET_TENANTS", {}, timeout=60.0))
        if reply["status"] != "SUCCESS":
            raise ValueError("NetBox did not return its tenants")
        return {row["slug"] for row in reply["tenants"]}
    except Exception as exc:  # noqa: BLE001 - any failure leaves ownership unknown
        raise access.PrefixSnapshotUnavailable("NetBox tenants are unavailable") from exc


def _assumed_binding(hub, tid):
    """True for the Admin tenant while LM only assumes its NetBox slug."""
    tenants = (getattr(hub.state, "tenant_state", None) or {}).get("tenants", {}) or {}
    return (access.same_tenant(tid, access.ADMIN_TENANT_ID)
            and not (tenants.get(tid) or {}).get("netbox_tenant_slug"))


def _fresh(hub, tid, now):
    """Require a recent successful ownership read, not an expired fallback."""
    key, _payload = access._prefix_scope(hub, tid)
    if not key or not access.tenant_prefix_snapshot_available(hub, tid):
        return False
    read_at = vars(hub).get("_tenant_prefix_read_at", {}).get(key, 0)
    if 0 <= now - read_at < access._PREFIX_CACHE_TTL:
        return True
    try:
        feed_at = hub.warm_last_fetched_at(access._PREFIX_FEED_NS, key) or 0
    except AttributeError:
        return False
    return (0 <= now - feed_at < access._PREFIX_CACHE_TTL
            and not access._feed_invalidated(hub, key)
            and access._read_vrfs_newer_than_feed(hub, key) is None)


@dataclass(frozen=True)
class Ownership:
    """Every tenant's current prefixes, valid only while their sources match.

    ``unmapped`` names tenants with no NetBox tenant behind them. An address
    nobody claims might be theirs, so while there are any it is not proven
    unassigned.
    """

    scopes: tuple
    networks: dict
    shared: str
    unmapped: tuple = ()

    def validate(self, hub):
        """Refuse stale, invalidated, deleted or rebound tenant ownership."""
        if _scopes(hub) != self.scopes or (access.shared_tenant_id() or "") != self.shared:
            raise access.PrefixSnapshotUnavailable("tenant ownership changed")
        now = time.time()
        for tid, nets in self.networks.items():
            if not _fresh(hub, tid, now):
                raise access.PrefixSnapshotUnavailable("tenant ownership is stale or unavailable")
            current = access.known_tenant_prefixes(hub, tid)
            try:
                parsed = {ipaddress.ip_network(p, strict=False) for p in current or []}
            except (TypeError, ValueError) as exc:
                raise access.PrefixSnapshotUnavailable("tenant ownership is malformed") from exc
            if parsed != set(nets):
                raise access.PrefixSnapshotUnavailable("tenant prefixes changed")

    def owner(self, address):
        """The one tenant owning ``address``, the shared tenant when it is
        proven unassigned, or None when ownership can't be verified."""
        try:
            addr = ipaddress.ip_address(str(address).split("/")[0].strip())
        except ValueError:
            return None
        claims = {tid for tid, nets in self.networks.items() if any(addr in net for net in nets)}
        # A shared supernet is what the agent scans, not a rival to a tenant's subnet.
        owners = {tid for tid in claims if not access.same_tenant(tid, self.shared)}
        if owners:
            return next(iter(owners)) if len(owners) == 1 else None
        return (self.shared or None) if claims or not self.unmapped else None


async def snapshot(hub, refresh=False):
    """Read every tenant's prefixes; ``refresh`` bypasses the prefix cache.

    Raises ``access.PrefixSnapshotUnavailable`` when any mapped tenant can't be
    read, because its subnets could overlap any address.
    """
    if refresh:
        access.clear_prefix_cache(hub)
    scopes = _scopes(hub)
    shared = access.shared_tenant_id() or ""
    keys = [key for _tid, key in scopes if key]
    if len(set(keys)) != len(keys):
        raise access.PrefixSnapshotUnavailable("two tenants use one NetBox tenant")
    slugs = await _netbox_slugs(hub)
    mapped = [tid for tid, key in scopes if key in slugs]
    # The shared tenant owns whatever is left over, and an assumed Admin slug
    # NetBox doesn't have owns nothing; neither can hide a private subnet.
    unmapped = tuple(tid for tid, key in scopes if key not in slugs
                     and not access.same_tenant(tid, shared) and not _assumed_binding(hub, tid))
    networks = await access._tenant_networks(hub, require_complete=True, tids=mapped)
    ownership = Ownership(scopes, networks, shared, unmapped)
    ownership.validate(hub)
    return ownership


def denials(hub, ownership, initiator, addresses, serves):
    """``(denied, held)`` among ``addresses``: those not to be scanned, and
    those with no verified owner.

    The initiator's and the owning tenant's exclusions both apply, and
    ``serves(owner)`` must allow the shared agent: a tenant with its own agent
    is never managed from outside (fleet rule 6.3)."""
    denied = set(nw_exclusions.denied(hub, initiator, addresses))
    held, by_owner = set(), {}
    for ip in addresses:
        owner = ownership.owner(ip)
        if owner is None:
            held.add(ip)
        else:
            by_owner.setdefault(owner, []).append(ip)
    for owner, ips in by_owner.items():
        denied |= nw_exclusions.denied(hub, owner, ips) if serves(owner) else set(ips)
    return denied, held - denied


def rules_of(hub, tenants):
    """Each tenant's exclusion rules, copied so a later change is noticed."""
    return {tid: copy.deepcopy(nw_exclusions.rules(hub, tid)) for tid in tenants}
