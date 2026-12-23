"""Serve a fixed synthetic snapshot only when trusted policy permits it."""

import re
from typing import Callable


_ENVIRONMENT_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_SNAPSHOT = "test-feed-synthetic-v1"


class SnapshotDenied(Exception):
    """The requested snapshot is unavailable or not approved."""


def read_snapshot(
    environment_id: str,
    snapshot_name: str,
    *,
    is_approved: Callable[[str, str], bool] | None = None,
) -> dict:
    """Return a new synthetic snapshot after an explicit trusted approval.

    Approval and caller authentication belong to the trusted relay, not the
    branch runtime. This function accepts no upstream data or credentials.
    """
    if (
        not isinstance(environment_id, str)
        or _ENVIRONMENT_ID.fullmatch(environment_id) is None
        or not isinstance(snapshot_name, str)
        or snapshot_name != _SNAPSHOT
        or is_approved is None
    ):
        raise SnapshotDenied("Snapshot unavailable")
    if is_approved(environment_id, snapshot_name) is not True:
        raise SnapshotDenied("Snapshot unavailable")
    return {
        "spokes": {
            "synthetic-spoke-1": {
                "clients": [],
                "proxmox_vms": [],
                "usb_devices": [],
                "vm_count": 0,
                "usb_count": 0,
            }
        },
        "generated_at": 0,
        "spoke_count": 1,
        "tenants": {},
        "client_count": 0,
    }
