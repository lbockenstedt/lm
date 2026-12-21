"""Hosted relay guard for clustered Proxmox maintenance (``AGENT_OS_MAINTENANCE``) in
``messaging/agent_hosting.py``.

The core marks a clustered enable with ``_maintenance_guarded: True`` only after its collective
preflight succeeds, and only for the exact ``enable-preflight:<private id>`` action. The hosted relay
is the last hop before the owning agent, so it must forward that marker only in that one case:

* a plain ``enable``, ``status`` or ``disable`` never carries a marker, whatever the caller sent;
* the exact ``True`` marker is preserved for the prepared ``enable-preflight:`` action;
* any other marker value (the string ``"true"``, ``1``, ``None``, ``False``) is dropped, never coerced.

These tests drive the real ``handle_system_command`` with a fake ``send_to_agent``.
"""

import pytest

from messaging.agent_hosting import AgentHostingControlPlane


def _plane(sent):
    """A hosting control plane whose ``send_to_agent`` records each (command, payload, agent id)."""
    plane = AgentHostingControlPlane.__new__(AgentHostingControlPlane)

    async def send_to_agent(cmd, payload, agent_id=None, timeout=None):
        """Record the forwarded command and answer like a healthy agent."""
        sent.append((cmd, dict(payload), agent_id))
        return {"status": "SUCCESS"}
    plane.send_to_agent = send_to_agent
    return plane


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["enable", "status", "disable"])
@pytest.mark.parametrize("marker", [True, "true", 1, None, False])
async def test_plain_maintenance_actions_never_forward_a_guard_marker(action, marker):
    """A plain enable, status or disable is forwarded without ``_maintenance_guarded``, even when the
    caller sends an exact True marker."""
    sent = []
    plane = _plane(sent)
    data = {"agent_id": "pve1", "action": action, "_maintenance_guarded": marker}
    assert await plane.handle_system_command("AGENT_OS_MAINTENANCE", data) == {"status": "SUCCESS"}
    cmd, payload, agent_id = sent[0]
    assert cmd == "OS_MAINTENANCE"
    assert payload["action"] == action
    assert agent_id == "pve1"
    assert "_maintenance_guarded" not in payload


@pytest.mark.asyncio
@pytest.mark.parametrize("marker", ["missing", True, "true", 1, None, False])
async def test_prepared_enable_forwards_only_an_exact_true_marker(marker):
    """The prepared ``enable-preflight:`` action keeps the marker only when it is exactly True. A
    string, an integer, null or False is dropped, not coerced to True."""
    sent = []
    plane = _plane(sent)
    data = {"agent_id": "pve1", "action": "enable-preflight:" + "a" * 32}
    if marker != "missing":
        data["_maintenance_guarded"] = marker
    await plane.handle_system_command("AGENT_OS_MAINTENANCE", data)
    payload = sent[0][1]
    assert payload["action"] == "enable-preflight:" + "a" * 32
    assert ("_maintenance_guarded" in payload) is (marker is True)
    if marker is True:
        assert payload["_maintenance_guarded"] is True


@pytest.mark.asyncio
async def test_relay_never_turns_a_prepared_marker_into_a_plain_enable_or_back():
    """A marker sent on a plain enable does not leak onto the prepared action, and a prepared action
    without a marker never gains one: the two requests are forwarded independently."""
    sent = []
    plane = _plane(sent)
    await plane.handle_system_command("AGENT_OS_MAINTENANCE",
                                      {"agent_id": "pve1", "action": "enable",
                                       "_maintenance_guarded": True})
    await plane.handle_system_command("AGENT_OS_MAINTENANCE",
                                      {"agent_id": "pve1", "action": "enable-preflight:" + "b" * 32})
    assert "_maintenance_guarded" not in sent[0][1]
    assert "_maintenance_guarded" not in sent[1][1]
