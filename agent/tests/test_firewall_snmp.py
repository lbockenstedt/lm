"""The base agent executes the fixed SNMPv3 query without a role or proxy."""
import asyncio
from unittest.mock import AsyncMock

from pysnmp.hlapi import asyncio as snmp
from pysnmp.hlapi.v3arch.asyncio import cmdgen
from pysnmp.proto.rfc1902 import Integer, ObjectName, OctetString, TimeTicks
from pysnmp.proto.rfc1905 import NoSuchObject, EndOfMibView

from agent_spoke import GenericAgent


def _poll():
    """Dispatch like the control plane with synthetic passphrases."""
    return asyncio.run(GenericAgent.handle_command(None, "AGENT_FIREWALL_SNMP", {
        "host": "192.0.2.10", "port": 161, "snmp_user": "observer",
        "api_key": "test-auth", "api_secret": "test-privacy"}))


def test_local_agent_reads_sparse_interfaces(monkeypatch):
    """Use the library's real MIB handling, mocking only network requests."""
    async def bulk(*args, **kwargs):
        """Return sparse IF-MIB columns terminated by end-of-view."""
        base = tuple(args[6][0])
        values = {2: {7: OctetString("WAN"), 12: OctetString("LAN")}, 8: {12: Integer(1)}, 4: {}}
        rows = [(ObjectName(base + (idx,)), val) for idx, val in values[base[-1]].items()]
        return None, 0, 0, rows + [(ObjectName(base), EndOfMibView())]

    get = AsyncMock(return_value=(None, 0, 0, [(None, NoSuchObject()), (None, TimeTicks(100)),
                                              (None, OctetString("edge"))]))
    monkeypatch.setattr(snmp, "get_cmd", get)
    monkeypatch.setattr(cmdgen, "bulk_cmd", bulk)
    result = _poll()
    assert result["status"] == "SUCCESS"
    assert get.await_args.args[2].transport_address == ("192.0.2.10", 161)
    assert result["data"]["version"] is None and result["data"]["uptime"] == "0:00:01"
    assert result["data"]["interfaces"] == [
        {"index": 7, "description": "WAN", "status": "unknown"},
        {"index": 12, "description": "LAN", "status": "up"}]


def test_no_false_success_or_credentials(monkeypatch, caplog):
    """Missing system data and transport errors cannot appear as valid samples."""
    get = AsyncMock(return_value=(None, 0, 0, [(None, NoSuchObject())] * 3))
    monkeypatch.setattr(snmp, "get_cmd", get)
    assert _poll()["status"] == "ERROR"
    get.side_effect = TimeoutError("test-privacy")
    failed = _poll()
    assert failed["status"] == "ERROR"
    assert "test-privacy" not in str(failed) + caplog.text
