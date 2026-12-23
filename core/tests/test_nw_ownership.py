"""Ownership of hosts found by a shared NW agent fails closed."""
import asyncio
import ipaddress
from types import SimpleNamespace

import pytest

import nw_ownership as ownership

UNAVAILABLE = ownership.access.PrefixSnapshotUnavailable


def _net(prefix):
    """Parse a test subnet."""
    return ipaddress.ip_network(prefix)


def _snapshot(unmapped=(), ra="10.2.0.0/24"):
    """Distinct tenant subnets inside a shared supernet."""
    return ownership.Ownership(
        (("cloud", "cloud"), ("ra", "ra"), ("shared", "shared")),
        {"cloud": [_net("10.1.0.0/24")], "ra": [_net(ra)],
         "shared": [_net("10.0.0.0/8")]}, "shared", unmapped)


@pytest.mark.parametrize("address,tenant", [
    ("10.1.0.3", "cloud"), ("10.2.0.4/24", "ra"), ("10.3.0.5", "shared"),
    ("192.168.1.1", "shared"), ("2001:db8::1", "shared"), ("not-an-ip", None),
])
def test_unique_owner_and_unassigned_fallback(address, tenant):
    """The shared supernet never outranks a tenant's own subnet."""
    assert _snapshot().owner(address) == tenant


@pytest.mark.parametrize("ra", ["10.1.0.0/24", "10.1.0.0/25"])
def test_overlapping_tenants_have_no_owner(ra):
    """Neither the first nor the more specific of two tenants wins."""
    assert _snapshot(ra=ra).owner("10.1.0.3") is None


@pytest.mark.parametrize("address,tenant", [
    ("10.1.0.3", "cloud"), ("10.3.0.5", "shared"), ("192.168.1.1", None)])
def test_unmapped_tenant_leaves_unclaimed_addresses_unproven(address, tenant):
    """Only an address some tenant claims is certain while a tenant is unreadable."""
    assert _snapshot(unmapped=("new",)).owner(address) == tenant


@pytest.mark.parametrize("change", ["stale", "deleted", "rebound", "shared", "prefix"])
def test_validation_refuses_changed_authority(monkeypatch, change):
    """Ownership read earlier can't authorize a write after its source changed."""
    current = _snapshot()
    scopes, shared, fresh = current.scopes, "shared", True
    prefixes = {tid: [str(n) for n in nets] for tid, nets in current.networks.items()}
    monkeypatch.setattr(ownership, "_scopes", lambda hub: scopes)
    monkeypatch.setattr(ownership, "_fresh", lambda *args: fresh)
    monkeypatch.setattr(ownership.access, "shared_tenant_id", lambda: shared)
    monkeypatch.setattr(ownership.access, "known_tenant_prefixes", lambda hub, tid: prefixes[tid])
    current.validate(SimpleNamespace())
    if change == "stale":
        fresh = False
    elif change == "deleted":
        scopes = scopes[1:]
    elif change == "rebound":
        scopes = (("cloud", "other"),) + scopes[1:]
    elif change == "shared":
        shared = "public"
    else:
        prefixes["cloud"] = ["10.9.0.0/24"]
    with pytest.raises(UNAVAILABLE):
        current.validate(SimpleNamespace())


def _stub_snapshot(monkeypatch, scopes, tenants, bindings=None):
    """Stub the reads under snapshot(); returns the hub and the tenants read."""
    read = []

    async def networks(hub, require_complete, tids):
        """Record which tenants' prefixes are read."""
        assert require_complete
        read.extend(tids)
        return {tid: [] for tid in tids}

    async def reply(*args, **kwargs):
        """Answer NETBOX_GET_TENANTS."""
        return {"payload": {"data": tenants}}
    monkeypatch.setattr(ownership, "_scopes", lambda hub: scopes)
    monkeypatch.setattr(ownership.access, "_tenant_networks", networks)
    monkeypatch.setattr(ownership.access, "shared_tenant_id", lambda: "shared")
    monkeypatch.setattr(ownership.access, "get_netbox_spoke", lambda hub: "ipam")
    monkeypatch.setattr(ownership.Ownership, "validate", lambda self, hub: None)
    return SimpleNamespace(request_response=reply, state=SimpleNamespace(
        tenant_state={"tenants": bindings or {}})), read


def _tenants(*slugs):
    """A successful NETBOX_GET_TENANTS reply."""
    return {"status": "SUCCESS", "tenants": [{"slug": s} for s in slugs]}


@pytest.mark.parametrize("slugs,bindings,read,unmapped", [
    # The assumed Admin slug doesn't exist in NetBox: Admin owns nothing.
    (("cloud", "shared"), {}, ["cloud", "shared"], ()),
    (("cloud", "shared", "default"), {}, ["default", "cloud", "shared"], ()),
    # A configured slug NetBox doesn't have is a broken mapping, not "nothing".
    (("cloud", "shared"), {"default": {"netbox_tenant_slug": "default"}},
     ["cloud", "shared"], ("default",)),
    (("shared",), {}, ["shared"], ("cloud",)),
])
def test_snapshot_separates_missing_tenants_from_empty_ones(
        monkeypatch, slugs, bindings, read, unmapped):
    """Tenants NetBox doesn't know are named, except the assumed Admin binding."""
    hub, seen = _stub_snapshot(
        monkeypatch, (("default", "default"), ("cloud", "cloud"), ("shared", "shared")),
        _tenants(*slugs), bindings)
    current = asyncio.run(ownership.snapshot(hub))
    assert (seen, current.unmapped) == (read, unmapped)


@pytest.mark.parametrize("scopes,tenants", [
    ((("cloud", "same"), ("ra", "same")), _tenants("same")),
    ((("cloud", "cloud"),), {"status": "ERROR"}),
    ((("cloud", "cloud"),), {"status": "SUCCESS"}),
])
def test_snapshot_refuses_duplicate_bindings_and_failed_tenant_list(monkeypatch, scopes, tenants):
    """Neither two tenants on one NetBox tenant nor a failed read is an answer."""
    hub, read = _stub_snapshot(monkeypatch, scopes, tenants)
    with pytest.raises(UNAVAILABLE):
        asyncio.run(ownership.snapshot(hub))
    assert read == []


def test_expired_read_is_not_fresh(monkeypatch):
    """An old warm copy can't stand in for a current read."""
    monkeypatch.setattr(ownership.access, "_prefix_scope", lambda *args: ("cloud", {}))
    monkeypatch.setattr(ownership.access, "tenant_prefix_snapshot_available", lambda *args: True)
    hub = SimpleNamespace(_tenant_prefix_read_at={"cloud": 1}, warm_last_fetched_at=lambda *args: 1)
    assert not ownership._fresh(hub, "cloud", 1 + ownership.access._PREFIX_CACHE_TTL)
