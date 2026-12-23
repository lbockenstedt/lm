"""Strict validation of read-only Proxmox safety evidence."""

import math
import re
from typing import Any, Optional


_FLAGS = (
    "clustered", "maintenance_intent_pending", "maintenance_busy", "draining",
    "drain_failed", "shutdown_pending", "preflight_active",
)
_HA_STATES = frozenset(("online", "maintenance", "pending", "unknown"))
_TASKS = frozenset(("vzdump", "qmdelsnapshot", "vzdelsnapshot"))
_GUEST = re.compile(r"(?:qemu|lxc):[0-9]+\Z")
_CLOCK_TOLERANCE_S = 60
_MAX_SAMPLE_S = 15


def pxmx_sample_out_of_date(reply: Any, requested_at: float, received_at: float) -> bool:
    """Whether the agent took this sample outside the hub's request, give or take a minute of clock
    difference. An old sample and a wrong clock look the same, so neither may count as current.
    A reply without a sample time is left to the validators, which reject it."""
    if not isinstance(reply, dict) or type(reply.get("sampled_at")) not in (int, float):
        return False
    return not (requested_at - _CLOCK_TOLERANCE_S <= reply["sampled_at"]
                <= received_at + _CLOCK_TOLERANCE_S)


def validate_pxmx_evac_observation(reply: Any, expected_node: str) -> dict:
    """Return only validated, redacted advisory evacuation observations."""
    # The reply must be for this node and must not claim progress or permission.
    if (not isinstance(reply, dict) or reply.get("status") != "SUCCESS"
            or reply.get("schema") != "pxmx-evac-observation-v1"
            or not isinstance(expected_node, str) or not expected_node
            or reply.get("node") != expected_node
            or reply.get("task_binding") != "unbound"
            or reply.get("progress") != "unknown" or reply.get("terminal") != "unknown"
            or reply.get("reboot_authorized") is not False):
        raise ValueError("invalid evacuation observation")
    # Counts and sample times must be plausible numbers.
    for key in ("running_guest_count", "observed_migration_count"):
        if type(reply.get(key)) is not int or not 0 <= reply[key] < 1000:
            raise ValueError("invalid evacuation observation count")
    for key in ("sampled_at", "elapsed_seconds"):
        value = reply.get(key)
        if (type(value) not in (int, float) or not 0 <= value <= 1_000_000_000_000
                or not math.isfinite(value)):
            raise ValueError("invalid evacuation observation timing")
    if reply["sampled_at"] == 0 or reply["elapsed_seconds"] > _MAX_SAMPLE_S:
        raise ValueError("invalid evacuation observation timing")
    # Keep only the known fields of an earlier drain failure.
    detail = reply.get("drain_failure_detail")
    if not isinstance(detail, dict) or detail.get("state") not in (
            "unknown", "active", "completed", "aborted", "failed"):
        raise ValueError("invalid drain observation")
    sanitized = {"state": detail["state"]}
    if detail["state"] == "failed":
        if (detail.get("code") not in ("unclassified", "inventory_config_unreadable")
                or detail.get("provenance") != "historical"):
            raise ValueError("invalid historical drain failure")
        sanitized.update(code=detail["code"], provenance="historical")
        if detail["code"] == "inventory_config_unreadable":
            observed = detail.get("observed_at")
            if (type(observed) not in (int, float) or not 0 < observed <= 1_000_000_000_000
                    or not math.isfinite(observed)
                    or detail.get("guest_kind") not in ("qemu", "lxc")
                    or detail.get("owner_scope") not in ("local", "remote")):
                raise ValueError("invalid historical guest failure")
            sanitized.update(observed_at=observed, guest_kind=detail["guest_kind"],
                             owner_scope=detail["owner_scope"])
    return {"running_guest_count": reply["running_guest_count"],
            "observed_migration_count": reply["observed_migration_count"],
            "task_binding": "unbound", "progress": "unknown", "terminal": "unknown",
            "drain_failure_detail": sanitized}


def assess_pxmx_evac_observations(observations: dict) -> Optional[dict]:
    """Block on observed drain failures or activity without claiming task ownership.

    ``observations`` maps each node name to its validated observation, or None when unavailable."""
    for node, row in observations.items():
        if not isinstance(row, dict):
            continue
        name = node.upper()
        detail = row["drain_failure_detail"]
        if detail["state"] == "failed":
            if detail.get("code") == "inventory_config_unreadable":
                return _not_ready(f"A previous drain on {name} could not read a guest configuration; check guest "
                                  "ownership and configuration access, then reconcile the drain.")
            return _not_ready(f"A previous drain on {name} failed; reconcile it before retrying.")
        if detail["state"] == "aborted":
            return _not_ready(f"A previous drain on {name} was aborted; reconcile it before retrying.")
        if detail["state"] == "active" or row["observed_migration_count"]:
            return _not_ready(f"Guests are being moved on {name}; wait for it to finish.")
    return None


def _not_ready(reason: str) -> dict:
    """Build a Not ready result."""
    return {"state": "not_ready", "reason": reason}


def validate_pxmx_safety_evidence(reply: Any, expected_node: str) -> dict:
    """Return a validated agent reply, or raise ValueError when it cannot prove its contents."""
    # The reply must be for this node, with every flag a real bool.
    if (not isinstance(reply, dict) or reply.get("status") != "SUCCESS"
            or reply.get("schema") != "pxmx-safety-evidence-v1"
            or not isinstance(expected_node, str) or not expected_node
            or reply.get("node") != expected_node):
        raise ValueError("invalid safety evidence identity or response")
    if any(type(reply.get(key)) is not bool for key in _FLAGS):
        raise ValueError("missing or invalid safety evidence flags")

    # Membership, HA states and recovery must agree with each other.
    members = reply.get("cluster_members")
    if (not isinstance(members, list) or not members
            or any(not isinstance(member, str) or not member for member in members)
            or members != sorted(set(members)) or expected_node not in members):
        raise ValueError("invalid cluster membership")
    ha_states = reply.get("ha_states")
    recovery = reply.get("startup_recovery_verified")
    if reply["clustered"]:
        if (not isinstance(ha_states, dict) or set(ha_states) != set(members)
                or any(not isinstance(state, str) or state not in _HA_STATES
                       for state in ha_states.values())
                or type(recovery) is not bool):
            raise ValueError("invalid cluster HA evidence")
    elif members != [expected_node] or ha_states is not None or recovery is not None:
        raise ValueError("invalid standalone evidence")

    # Running guests, and the locks and tasks that block maintenance on this node.
    guests = reply.get("running_guests")
    if (not isinstance(guests, list)
            or any(not isinstance(guest, str) or not _GUEST.fullmatch(guest) for guest in guests)
            or guests != sorted(set(guests))):
        raise ValueError("invalid running guest evidence")
    blockers = reply.get("blockers")
    if not isinstance(blockers, list):
        raise ValueError("invalid blocker evidence")
    for blocker in blockers:
        if not isinstance(blocker, dict) or blocker.get("node") != expected_node:
            raise ValueError("invalid blocker owner")
        if blocker.get("type") == "lock":
            if (blocker.get("kind") not in ("qemu", "lxc")
                    or type(blocker.get("vmid")) is not int or blocker["vmid"] <= 0
                    or not isinstance(blocker.get("lock"), str) or not blocker["lock"].strip()):
                raise ValueError("invalid VM lock evidence")
        elif blocker.get("type") == "task":
            if not isinstance(blocker.get("task"), str) or blocker["task"] not in _TASKS:
                raise ValueError("invalid task blocker evidence")
        else:
            raise ValueError("invalid blocker type")

    # Sample times.
    for key in ("sampled_at", "elapsed_seconds"):
        value = reply.get(key)
        if (type(value) not in (int, float) or value < 0
                or (type(value) is float and not math.isfinite(value))):
            raise ValueError("invalid safety evidence timing")
    if reply["elapsed_seconds"] > _MAX_SAMPLE_S:
        raise ValueError("safety evidence took too long to sample")
    return reply


def _assess_member(row: dict, state: str, own_reboot: bool) -> Optional[dict]:
    """Return why this member blocks the operation, or None when it does not.

    ``own_reboot`` marks the node that is already in maintenance and about to reboot: its own
    pending intent, unverified boot recovery and completed guest shutdowns are the normal result
    of entering maintenance, so they don't block it. On any other node they do."""
    name = row["node"].upper()
    if row["drain_failed"]:
        return _not_ready(f"A drain on {name} failed; reconcile its guests before retrying.")
    if row["draining"]:
        return _not_ready(f"{name} is still moving its guests off.")
    if row["preflight_active"]:
        return _not_ready(f"A maintenance check is running on {name}.")
    if row["maintenance_busy"]:
        return _not_ready(f"A maintenance operation is running on {name}.")
    if row["blockers"]:
        kinds = {blocker["type"] for blocker in row["blockers"]}
        what = " and ".join(text for kind, text in (
            ("lock", "VM lock"), ("task", "backup or snapshot task")) if kind in kinds)
        return _not_ready(f"A {what} on {name} is blocking maintenance.")
    if state == "unknown":
        return {"state": "unknown", "reason": f"The HA state of {name} is unknown."}
    if own_reboot:
        if state != "maintenance":
            return _not_ready(f"{name} is not in maintenance mode.")
        if row["running_guests"]:
            return _not_ready(f"{len(row['running_guests'])} guest(s) are still running on {name}.")
        # An agent that doesn't report whether the shutdowns finished can't prove that they did.
        if row["shutdown_pending"] and row.get("shutdown_unresolved") is not False:
            return _not_ready(f"A guest shutdown on {name} is not confirmed; reconcile it first.")
        return None
    if state == "maintenance":
        return _not_ready(f"{name} is in maintenance mode.")
    if state != "online":
        return _not_ready(f"{name} is changing its HA state.")
    if row["maintenance_intent_pending"]:
        return _not_ready(f"{name} has a maintenance change pending.")
    if row["shutdown_pending"]:
        return _not_ready(f"Guests shut down for maintenance on {name} are not restored yet.")
    if not row["startup_recovery_verified"]:
        return {"state": "unknown", "reason": f"{name} has not confirmed its recovery since it started."}
    return None


def assess_pxmx_safety(samples: Any, members: Any, target: str, mode: str) -> dict:
    """Assess one cluster against the agents' reboot and maintenance rules.

    ``drain`` asks if ``target`` may enter maintenance and reboot (every member must be online
    and idle). ``reboot`` asks if ``target``, already in maintenance, may reboot now. Ready needs
    a valid, matching sample from every member; anything missing or inconsistent is unknown."""
    unknown = {"state": "unknown", "reason": "Cluster safety evidence is incomplete or invalid."}
    if (mode not in ("drain", "reboot") or not isinstance(members, list) or not members
            or any(not isinstance(member, str) or not member for member in members)
            or members != sorted(set(members)) or target not in members
            or not isinstance(samples, dict) or set(samples) != set(members)):
        return unknown
    try:
        rows = [validate_pxmx_safety_evidence(samples[node], node) for node in members]
    except ValueError:
        return unknown
    if any(not row["clustered"] or row["cluster_members"] != members for row in rows):
        return unknown
    states = rows[0]["ha_states"]
    if any(row["ha_states"] != states for row in rows):
        return unknown
    # The target's own problems first, then its peers; a known blocker wins over an unknown.
    rows.sort(key=lambda row: row["node"] != target)
    results = [_assess_member(row, states[row["node"]], mode == "reboot" and row["node"] == target)
               for row in rows]
    found = [result for result in results if result]
    found.sort(key=lambda result: result["state"] != "not_ready")
    return found[0] if found else {"state": "ready", "reason": "Safety checks passed."}
