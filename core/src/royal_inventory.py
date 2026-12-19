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


def tenant_device(hub, tenant_id, device_id):
    """Find one visible, non-excluded device assigned to this tenant."""
    device = unique_devices(hub).get(device_id)
    return device if device_belongs_to_tenant(device, tenant_id) else None
