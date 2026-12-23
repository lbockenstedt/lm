"""Operator-owned nftables policy; no branch-provided rule expressions."""

import hashlib
import json

CONTROLLER_MARK = 0x4C4D


def ruleset(table: str, bridge: str, ingress_uid: int) -> dict:
    """Allow only trusted host TCP ingress and its replies on one bridge."""
    objects = [{"table": {"family": "inet", "name": table}}]
    for name, hook in (("input", "input"), ("forward", "forward"), ("output", "output")):
        objects.append({"chain": {
            "family": "inet", "table": table, "name": name, "type": "filter",
            "hook": hook, "prio": -50, "policy": "accept",
        }})

    def match(left: dict, right: str | int) -> dict:
        """Build a literal equality, never interpolate nft syntax."""
        return {"match": {"op": "==", "left": left, "right": right}}

    def rule(chain: str, expressions: list[dict], verdict: str) -> None:
        """Append an ordered rule scoped to this environment's bridge."""
        objects.append({"rule": {
            "family": "inet", "table": table, "chain": chain,
            "expr": [*expressions, {verdict: None}],
        }})

    incoming = match({"meta": {"key": "iifname"}}, bridge)
    outgoing = match({"meta": {"key": "oifname"}}, bridge)
    tcp = match({"meta": {"key": "l4proto"}}, "tcp")
    # INPUT accepts replies, never a new workload connection to the host.
    rule("input", [
        incoming, tcp, match({"ct": {"key": "direction"}}, "reply"),
        match({"ct": {"key": "state"}}, "established"),
        match({"payload": {"protocol": "tcp", "field": "sport"}}, 10443),
    ], "accept")
    rule("input", [incoming], "drop")
    rule("forward", [incoming], "drop")
    rule("forward", [outgoing], "drop")
    for state in ("new", "established"):
        rule("output", [
            outgoing, tcp, match({"meta": {"key": "skuid"}}, ingress_uid),
            match({"ct": {"key": "direction"}}, "original"),
            match({"ct": {"key": "state"}}, state),
            match({"payload": {"protocol": "tcp", "field": "dport"}}, 10443),
        ], "accept")
        # Only the privileged controller can create marked connection FDs.
        rule("output", [
            outgoing, tcp, match({"meta": {"key": "skuid"}}, 0),
            match({"meta": {"key": "mark"}}, CONTROLLER_MARK),
            match({"ct": {"key": "direction"}}, "original"),
            match({"ct": {"key": "state"}}, state),
            match({"payload": {"protocol": "tcp", "field": "dport"}}, 10443),
        ], "accept")
    rule("output", [outgoing], "drop")
    return {"nftables": objects}


def transaction(document: dict, operation: str = "add") -> str:
    """Serialize one atomic, table-scoped nftables transaction."""
    return json.dumps({"nftables": [
        {operation: item} for item in document["nftables"]
    ]}, separators=(",", ":"))


def normalized(document: dict) -> dict:
    """Ignore kernel handles, but retain rule order and every policy field."""
    objects = []
    for item in document["nftables"]:
        if "metainfo" in item:
            continue
        objects.append({
            kind: {key: value for key, value in body.items() if key != "handle"}
            for kind, body in item.items()
        })
    return {"nftables": objects}


def profile_digest(ingress_uid: int) -> str:
    """Bind operator approval to this exact policy template and trusted UID."""
    serialized = json.dumps(ruleset("profile", "profile", ingress_uid), sort_keys=True)
    return hashlib.sha256(serialized.encode()).hexdigest()
