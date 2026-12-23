"""Shared, fail-closed Royal device selection."""

from collections import Counter

import access


def device_address(device):
    """Choose the configured FQDN or management address without coercing objects."""
    for key in ("fqdn", "address", "mgmt_ip", "primary_ip", "ip"):
        value = device.get(key)
        if isinstance(value, str) and value.strip():
            address = value.strip().split("/", 1)[0] if key != "fqdn" else value.strip()
            if address:
                return address
    return ""


def unique_devices(hub):
    """Return records whose nonempty IDs identify exactly one configured device."""
    config = (hub.state.system_state or {}).get("global_config", {}) or {}
    devices = [d for d in (config.get("nw_devices") or []) if isinstance(d, dict)]
    ids = [d.get("id").strip() if isinstance(d.get("id"), str) else "" for d in devices]
    counts = Counter(ids)
    return {did: device for did, device in zip(ids, devices) if did and counts[did] == 1}


def device_belongs_to_tenant(device, tenant_id):
    """Only explicit tenant devices not excluded from Royal may be selected."""
    return (isinstance(device, dict) and device.get("royal_exclude") is not True
            and access.tenant_among(device.get("tenant_id"), [tenant_id]))


def removal_evidence(hub, tenant_id, exported_ids):
    """Tell the document sync which missing devices are not confirmed removals.

    Returns ``(unavailable, complete)``. ``unavailable`` lists this tenant's
    device IDs that are still configured but were not exported (duplicate ID,
    or no name or address). ``complete`` is False when the inventory cannot
    account for every device of the tenant, so nothing may be removed. Only
    records of ``tenant_id`` are named; another tenant's IDs never are."""
    config = (hub.state.system_state or {}).get("global_config")
    records = config.get("nw_devices") if isinstance(config, dict) else None
    # A missing or damaged list is a failed load, not an empty network.
    if not isinstance(records, list):
        return [], False
    unavailable, complete = set(), True
    for device in records:
        if not isinstance(device, dict):
            complete = False
            continue
        if not device_belongs_to_tenant(device, tenant_id):
            # No tenant means unassigned, so not this tenant's. A tenant that is
            # not text is damaged, and could have been this one.
            if not isinstance(device.get("tenant_id"), (str, type(None))):
                complete = False
            continue
        device_id = device.get("id")
        if not isinstance(device_id, str) or not device_id.strip():
            complete = False
        elif device_id.strip() not in exported_ids:
            unavailable.add(device_id.strip())
    return sorted(unavailable), complete


def tenant_device(hub, tenant_id, device_id):
    """Find one visible, non-excluded device assigned to this tenant."""
    device = unique_devices(hub).get(device_id)
    return device if device_belongs_to_tenant(device, tenant_id) else None
