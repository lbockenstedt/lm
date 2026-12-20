"""Tenant-wide NW discovery denials. No agent or request overrides."""
import ipaddress

import access


def normalize(value):
    """Validate the entire replacement before committing any edits."""
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("Supply a list of at most 256 exclusions")
    rows = {}
    for row in value:
        if not isinstance(row, dict) or not isinstance(row.get("cidr"), str):
            raise ValueError("Each exclusion needs an IPv4 address or subnet")
        reason = row.get("reason", "")
        if not isinstance(reason, str) or len(reason) > 200 or len(reason.splitlines()) > 1:
            raise ValueError("Use a single line of up to 200 characters for the reason")
        # Reject host bits rather than silently excluding a broader range.
        try:
            network = ipaddress.IPv4Network(row["cidr"].strip(), strict=True)
        except ValueError as exc:
            raise ValueError("Enter an IPv4 address or a subnet with no host bits set") from exc
        rows[str(network)] = reason.strip()
    return [{"cidr": key, "reason": reason} for key, reason in rows.items()]


def rules(hub, tid):
    """Include every matching spelling, without borrowing another tenant's rules."""
    gc = hub.state.system_state.get("global_config") or {}
    config = gc.get("nw_tenant_cfg") or {}
    keys = access.tenant_keys_in(config, tid) if tid else [""]
    return [row for key in keys for row in
            ((config.get(key) or {}).get("scan") or {}).get("exclusions", [])]


def denied(hub, tid, addresses):
    """Match host addresses against saved networks without expanding subnets."""
    networks = [ipaddress.IPv4Network(row["cidr"]) for row in rules(hub, tid)]
    blocked = set()
    if networks:
        for ip in addresses:
            try:
                addr = ipaddress.ip_address(str(ip).split("/")[0].strip())
            except ValueError:
                blocked.add(ip)
                continue
            if any(addr in network for network in networks):
                blocked.add(ip)
    return blocked


async def excluded(hub, tid, addresses, spoke_id):
    """A saved denial always wins, even where two VRFs use identical ranges."""
    owner = access.spoke_owner_tenant(hub, spoke_id)
    foreign = await access.foreign_tenant_ips(
        hub, tid, addresses, own_vrf_only=bool(owner) and access.tenant_in(owner, tid))
    return foreign | denied(hub, tid, addresses)


def hidden(hub, tid, addresses):
    """Filter historical observations without triggering a live NetBox read."""
    if not addresses:
        return set()
    networks = {}
    for key in access._scope_tenant_ids(hub):
        networks[key] = []
        for prefix in access.known_tenant_prefixes(hub, key) or []:
            try:
                networks[key].append(ipaddress.ip_network(prefix, strict=False))
            except ValueError:
                continue
    return denied(hub, tid, addresses) | access.foreign_ips_in_networks(
        hub, tid, addresses, networks, own_vrf_only=True)
