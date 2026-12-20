"""Fixed, read-only firewall telemetry for the generic LM Agent."""
import asyncio
import ipaddress
import logging
from datetime import timedelta

logger = logging.getLogger("GenericAgent")


async def poll_firewall(data):
    """Validate the single target and keep credentials and raw exceptions off the wire."""
    try:
        addr = ipaddress.IPv4Address(str(data["host"]))
        port = int(data["port"])
        if (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved
                or addr.is_unspecified or not 1 <= port <= 65535):
            raise ValueError("Invalid firewall endpoint")
        # Never accept a caller-defined OID, operation, or transport.
        async with asyncio.timeout(25):
            snapshot = await _snmp_snapshot(str(addr), port, data["snmp_user"],
                                            data["api_key"], data["api_secret"])
        return {"status": "SUCCESS", "data": snapshot}
    except Exception as exc:
        logger.warning("Firewall SNMPv3 query failed (%s)", type(exc).__name__)
        return {"status": "ERROR", "message": "Firewall SNMPv3 query failed."}


async def _snmp_snapshot(host, port, user, auth_key, priv_key):
    """Read system identity, agent uptime and bounded IF-MIB columns."""
    from pysnmp.hlapi import asyncio as snmp
    from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject

    def oid(path):
        """Use numeric identifiers only; no vendor MIB downloads."""
        return snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1." + path))

    def checked(reply):
        """Keep protocol errors out of successful observations."""
        error, status, _, bindings = reply
        if error or status:
            raise ValueError("SNMP request failed")
        return bindings

    def missing(value):
        """Unsupported MIB values are not zeros or successful observations."""
        return isinstance(value, (NoSuchInstance, NoSuchObject, EndOfMibView))

    # A fresh engine isolates USM credentials and engine state between firewalls.
    engine = await asyncio.to_thread(snmp.SnmpEngine)
    try:
        auth = snmp.UsmUserData(user, auth_key, priv_key, authProtocol=snmp.USM_AUTH_HMAC192_SHA256,
                                privProtocol=snmp.USM_PRIV_CFB128_AES)
        target = await snmp.UdpTransportTarget.create((host, port), timeout=2, retries=1)
        args = (engine, auth, target, snmp.ContextData())
        bindings = checked(await snmp.get_cmd(*args, oid("1.1.0"), oid("1.3.0"), oid("1.5.0"),
                                              lookupMib=False))
        description, ticks, name = [None if missing(v) else v for _, v in bindings]
        if all(v is None for v in (description, ticks, name)):
            raise ValueError("No system information")
        # Join sparse tables by ifIndex rather than assuming consecutive port numbers.
        rows = {}
        states = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant",
                  6: "not present", 7: "lower layer down"}
        for column, field in ((2, "description"), (8, "status"), (4, "mtu")):
            async for reply in snmp.bulk_walk_cmd(*args, 0, 16, oid(f"2.2.1.{column}"),
                                                  lexicographicMode=False, maxRows=257,
                                                  maxCalls=32, lookupMib=False):
                for path, value in checked(reply):
                    if missing(value):
                        continue
                    index = int(path[-1])
                    row = rows.setdefault(index, {"index": index, "status": "unknown"})
                    if field == "description":
                        row[field] = value.prettyPrint()[:160]
                    elif field == "status":
                        row[field] = states.get(int(value), "unknown")
                    else:
                        row[field] = int(value)
        return {"hostname": name.prettyPrint()[:128] if name is not None else None,
                "version": description.prettyPrint()[:256] if description is not None else None,
                "uptime": str(timedelta(seconds=int(ticks) // 100)) if ticks is not None else None,
                "interfaces": [rows[i] for i in sorted(rows)[:256]], "truncated": len(rows) > 256}
    finally:
        engine.close_dispatcher()
