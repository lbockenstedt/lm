"""Focused tests for the synthetic-only feed contract."""

import pytest

from core.src.test_feed_scrub import build_payloads
from developer.feed.snapshots import SnapshotDenied, read_snapshot


ENV_ID = "a" * 32
OTHER_ENV_ID = "b" * 32
SNAPSHOT = "test-feed-synthetic-v1"


def test_snapshot_requires_explicit_approval():
    """Missing, negative and merely truthy decisions do not approve data."""
    with pytest.raises(SnapshotDenied):
        read_snapshot(ENV_ID, SNAPSHOT)
    for decision in (False, None, 1, "yes"):
        with pytest.raises(SnapshotDenied):
            read_snapshot(ENV_ID, SNAPSHOT, is_approved=lambda *_: decision)


def test_snapshot_is_fixed_and_independent():
    """Every read creates a fresh fixed fixture, without returning caller data."""
    calls = []

    def approve(environment, snapshot):
        calls.append((environment, snapshot))
        return True

    result = read_snapshot(ENV_ID, SNAPSHOT, is_approved=approve)
    assert result == {
        "spokes": {"synthetic-spoke-1": {
            "clients": [], "proxmox_vms": [], "usb_devices": [],
            "vm_count": 0, "usb_count": 0,
        }},
        "generated_at": 0,
        "spoke_count": 1,
        "tenants": {},
        "client_count": 0,
    }
    result["spokes"]["synthetic-spoke-1"]["clients"].append({"name": "modified"})
    assert read_snapshot(OTHER_ENV_ID, SNAPSHOT, is_approved=approve)["spokes"]["synthetic-spoke-1"]["clients"] == []
    assert calls == [(ENV_ID, SNAPSHOT), (OTHER_ENV_ID, SNAPSHOT)]


@pytest.mark.parametrize(
    ("environment", "snapshot"),
    [("../other", SNAPSHOT), (ENV_ID, "production"), (None, SNAPSHOT)],
)
def test_unknown_snapshot_and_invalid_environment_fail_before_approval(environment, snapshot):
    """Unknown data and invalid IDs cannot reach the approval policy."""
    def approve(*_):
        pytest.fail("approval must not see invalid requests")

    with pytest.raises(SnapshotDenied):
        read_snapshot(environment, snapshot, is_approved=approve)


def test_approval_errors_do_not_grant_access():
    """Approval failures propagate instead of producing data."""
    def approve(*_):
        raise RuntimeError("unavailable")

    with pytest.raises(RuntimeError):
        read_snapshot(ENV_ID, SNAPSHOT, is_approved=approve)


def test_policy_is_checked_on_every_read():
    """A later denied request must not reuse a previously approved result."""
    decisions = iter([True, False])

    def approve(*_):
        return next(decisions)

    read_snapshot(ENV_ID, SNAPSHOT, is_approved=approve)
    with pytest.raises(SnapshotDenied):
        read_snapshot(ENV_ID, SNAPSHOT, is_approved=approve)


def test_synthetic_fixture_can_be_consumed_as_preserved_feed():
    """Exercise the existing feed receiver's preserved-snapshot adapter."""
    snapshot = read_snapshot(ENV_ID, SNAPSHOT, is_approved=lambda *_: True)
    payloads = build_payloads({"_preserved": snapshot}, "synthetic", "feed-")
    assert payloads == snapshot["spokes"]
