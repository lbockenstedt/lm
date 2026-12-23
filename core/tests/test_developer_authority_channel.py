"""Offline binding tests; none establish authenticated IPC or stream containment."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from developer.authority_channel import (
    BoundGrant,
    OfflineChannelError,
    OfflineGrantRegistry,
    Reservation,
)
from developer.portal.session_authority import ResourceFence

CONTROLLER = "a" * 64
AUTHORITY = "A" * 43
FENCE = ResourceFence("b" * 32, "c" * 32, 1, "policy-1")


@pytest.fixture
def registry():
    """Create an explicitly opted-in, deterministic offline model."""
    return OfflineGrantRegistry(CONTROLLER, AUTHORITY, enabled=True, clock=lambda: 100.0)


def bound(registry):
    """Prepare a tuple and simulate an authority's independent binding."""
    draft = registry.prepare(FENCE)
    reservation = registry.finalize(draft, 130.0)
    return BoundGrant(reservation, AUTHORITY, "d" * 32, "e" * 32)


def test_default_disabled_and_record_never_authorizes(registry):
    with pytest.raises(OfflineChannelError, match="disabled"):
        OfflineGrantRegistry(CONTROLLER, AUTHORITY)
    registry.record(bound(registry))
    assert registry.state() == {
        "blocked": False, "execution_authorized": False, "containment_verified": False,
    }


@pytest.mark.parametrize("change", [
    lambda r: replace(r, fence=replace(r.fence, policy_revision="policy-2")),
    lambda r: replace(r, fence=replace(r.fence, generation=2)),
    lambda r: replace(r, controller_epoch="f" * 64),
    lambda r: replace(r, sequence="2"),
    lambda r: replace(r, connection_id="f" * 32),
    lambda r: replace(r, authorization_deadline=129.0),
])
def test_any_reservation_mismatch_poisoned(registry, change):
    grant = bound(registry)
    with pytest.raises(OfflineChannelError):
        registry.record(replace(grant, reservation=change(grant.reservation)))
    assert registry.state()["blocked"]
    with pytest.raises(OfflineChannelError):
        registry.record(grant)


def test_wrong_authority_and_replay_block(registry):
    grant = bound(registry)
    with pytest.raises(OfflineChannelError):
        registry.record(replace(grant, authority_epoch="B" * 43))
    assert registry.state()["blocked"]


def test_concurrent_replay_can_record_only_once(registry):
    grant = bound(registry)

    def attempt():
        try:
            registry.record(grant)
            return True
        except OfflineChannelError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert sorted(results) == [False, True]
    assert registry.state()["blocked"]


def test_lease_handle_reuse_blocks(registry):
    first = bound(registry)
    registry.record(first)
    other = bound(registry)
    with pytest.raises(OfflineChannelError):
        registry.record(replace(other, lease_handle=first.lease_handle))
    assert registry.state()["blocked"]


@pytest.mark.parametrize("deadline", [100.0, 160.1, float("nan"), float("inf"), 130, True])
def test_invalid_deadline_blocks(registry, deadline):
    draft = registry.prepare(FENCE)
    with pytest.raises(OfflineChannelError):
        registry.finalize(draft, deadline)
    assert registry.state()["blocked"]


def test_expired_decision_and_backwards_clock_block():
    now = [100.0]
    registry = OfflineGrantRegistry(CONTROLLER, AUTHORITY, enabled=True, clock=lambda: now[0])
    grant = bound(registry)
    now[0] = 130.0
    with pytest.raises(OfflineChannelError):
        registry.record(grant)
    assert registry.state()["blocked"]

    now[0] = 100.0
    registry = OfflineGrantRegistry(CONTROLLER, AUTHORITY, enabled=True, clock=lambda: now[0])
    grant = bound(registry)
    now[0] = 99.0
    with pytest.raises(OfflineChannelError):
        registry.record(grant)


def test_block_does_not_assert_containment(registry):
    grant = bound(registry)
    registry.block()
    with pytest.raises(OfflineChannelError):
        registry.record(grant)
    with pytest.raises(OfflineChannelError):
        registry.prepare(FENCE)
    assert registry.state()["containment_verified"] is False


def test_capacity_exhaustion_does_not_reuse_entries(registry):
    for _ in range(1024):
        registry.prepare(FENCE)
    with pytest.raises(OfflineChannelError):
        registry.prepare(FENCE)
    assert registry.state()["blocked"]


def test_new_registry_does_not_adopt_old_grant():
    first = OfflineGrantRegistry(CONTROLLER, AUTHORITY, enabled=True, clock=lambda: 100.0)
    grant = bound(first)
    second = OfflineGrantRegistry(CONTROLLER, AUTHORITY, enabled=True, clock=lambda: 100.0)
    with pytest.raises(OfflineChannelError):
        second.record(grant)
    assert second.state()["blocked"]


@pytest.mark.parametrize("sequence", ["0", "01", "-1", str(1 << 64), 1])
def test_noncanonical_sequence_rejected(sequence):
    with pytest.raises(ValueError):
        Reservation(FENCE, CONTROLLER, sequence, "d" * 32, 130.0)
