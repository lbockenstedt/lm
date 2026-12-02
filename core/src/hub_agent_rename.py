"""Hub-managed, tenant-prefixed ids for relayed node agents.

A relayed agent (a Proxmox node agent) reports an id that defaults to its
hostname. Two machines in different tenants can share a hostname, so the hub's
name→install_uuid alias flaps between them. Once an agent belongs to a tenant the
hub renames it ``<TENANT>-<base id>`` (SET_AGENT_ID over the spoke relay); until
then it keeps its plain id. Until both machines are renamed, the hub also stops a
second live machine from taking over an id whose first holder is still reporting.
"""

# Postpone evaluation of type hints so annotations are never evaluated at runtime.
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Optional

import access as _access

# Use the hub's main logger so rename events appear with other hub output.
logger = logging.getLogger("Hub")

# An agent id is at most this long (the agent refuses anything longer).
AGENT_ID_MAX = 63
# Minimum gap between rename attempts for one agent (a failure is retried after it).
RENAME_RETRY_S = 300
# A holder of an id that reported within this window is "live" for collision checks.
HOLDER_LIVE_S = 120
# Collision events/warnings for one (id, uuid) pair are logged at most this often.
COLLISION_LOG_S = 3600


def tenant_id_prefix(tenant_name: str) -> str:
    """Upper-case, id-safe form of a tenant name ("" when nothing usable is left)."""
    return re.sub(r"[^A-Za-z0-9]+", "-", str(tenant_name or "")).strip("-").upper()


def desired_agent_id(prefix: str, base: str) -> str:
    """``<PREFIX>-<base>`` capped at AGENT_ID_MAX; "" without a prefix or base."""
    if not prefix or not base:
        return ""
    # Shorten the prefix (never the base) so distinct agents keep distinct ids.
    prefix = prefix[:max(1, AGENT_ID_MAX - len(base) - 1)].rstrip("-")
    return f"{prefix}-{base}"[:AGENT_ID_MAX].rstrip("-._")


class HubAgentRenameMixin:
    """Collision guard + tenant-prefix rename for relayed agents."""

    def _agent_rename_state(self) -> dict:
        """Lazily created in-memory bookkeeping (live-seen, retry, unsupported, log)."""
        st = getattr(self, "_agent_rename_st", None)
        if st is None:
            st = {"seen": {}, "last": {}, "inflight": set(),
                  "unsupported": set(), "logged": {}, "renamed": {}}
            self._agent_rename_st = st
        return st

    def _note_agent_uuid_seen(self, install_uuid: str) -> None:
        """Remember that this install_uuid just reported (feeds the live-holder check)."""
        if install_uuid:
            self._agent_rename_state()["seen"][install_uuid] = time.time()

    def _agent_id_collides(self, agent_id: str, install_uuid: str,
                           spoke_id: str) -> bool:
        """True when ``agent_id`` is held by a different, still-reporting machine.

        The holder is the install_uuid the id is armed to. A different uuid that
        presents the same id while the holder reported in the last HOLDER_LIVE_S
        is a second machine with the same name, not a re-image: its frames are
        dropped (no identity, tenant, routing or telemetry writes) and it is asked
        to take its tenant-prefixed id. A holder that has gone quiet is a re-image
        and takes the old path, as before.
        """
        if not agent_id or not install_uuid:
            return False
        holder = (getattr(self, "agent_id_alias", {}) or {}).get(agent_id)
        if not holder or holder == install_uuid:
            return False
        seen = self._agent_rename_state()["seen"].get(holder, 0.0)
        if time.time() - seen > HOLDER_LIVE_S:
            return False
        st = self._agent_rename_state()
        key = (agent_id, install_uuid)
        now = time.time()
        if now - st["logged"].get(key, 0.0) >= COLLISION_LOG_S:
            st["logged"][key] = now
            holder_info = (getattr(self, "agent_info", {}) or {}).get(holder) or {}
            self.record_spoke_event(
                spoke_id, "agent_id_collision",
                f"agent id {agent_id} is in use by another machine "
                f"(uuid {holder[:8]}… via {holder_info.get('spoke_id') or '?'}); "
                f"this one ({install_uuid[:8]}…) is ignored until it is assigned "
                f"to a tenant and renamed, or re-installed with a unique --id")
            logger.warning("[identity] agent id %s: uuid %s collides with live "
                           "holder %s; frame dropped", agent_id, install_uuid, holder)
        return True

    def _maybe_rename_agent(self, agent_id: str, install_uuid: str, spoke_id: str,
                            tenant_id: Optional[str]) -> None:
        """Ask the agent to adopt ``<TENANT>-<base id>`` when it is in a tenant.

        Runs in the background (the relay handler must not wait for the reply) and
        at most once per RENAME_RETRY_S per agent. An agent that answers "Unknown
        command" is an older build and is not asked again this run.
        """
        if not agent_id or not install_uuid or not tenant_id:
            return
        st = self._agent_rename_state()
        now = time.time()
        if install_uuid in st["inflight"] or install_uuid in st["unsupported"] \
                or now - st["last"].get(install_uuid, 0.0) < RENAME_RETRY_S:
            return
        tenant = self.state.get_tenant(tenant_id)
        # The shared tenant always prefixes as SHARED, whatever its display name.
        prefix = ("SHARED" if _access.tenant_is_shared(tenant_id)
                  else tenant_id_prefix((tenant or {}).get("name") or ""))
        bases = self.state.system_state.get("agent_base_ids") or {}
        base = bases.get(install_uuid) or agent_id
        # Already prefixed (renamed before the hub remembered a base): leave it.
        if prefix and not bases.get(install_uuid) \
                and agent_id.upper().startswith(prefix + "-"):
            return
        desired = desired_agent_id(prefix, base)
        if not desired or desired == agent_id:
            return
        # Never take an id another machine holds.
        holder = (getattr(self, "agent_id_alias", {}) or {}).get(desired)
        if holder and holder != install_uuid:
            logger.warning("[identity] cannot rename agent %s to %s: id held by %s",
                           agent_id, desired, holder)
            return
        st["last"][install_uuid] = now
        st["inflight"].add(install_uuid)
        asyncio.create_task(self._rename_agent_task(
            agent_id, install_uuid, spoke_id, desired, base))

    def _rename_agent_for_tenant(self, agent_id: str, install_uuid: str,
                                 spoke_id: str, agent_pk: str) -> None:
        """Rename the agent when its own config puts it in a non-shared tenant."""
        # The agent reconnected under the id the hub gave it: free its old names
        # so another machine can use the plain id.
        renamed = self._agent_rename_state()["renamed"]
        if renamed.get(install_uuid) == agent_id:
            del renamed[install_uuid]
            alias = self.agent_id_alias
            for name in [n for n, g in alias.items()
                         if g == install_uuid and n != agent_id]:
                del alias[name]
        cs = ((self.state.system_state.get("agent_config") or {})
              .get(agent_pk, {}).get("client_simulation") or {})
        tid = cs.get("tenant_id")
        if tid:
            self._maybe_rename_agent(agent_id, install_uuid, spoke_id, tid)

    async def _rename_agent_task(self, agent_id: str, install_uuid: str,
                                 spoke_id: str, desired: str, base: str) -> None:
        """Send SET_AGENT_ID through the spoke relay and record the outcome."""
        st = self._agent_rename_state()
        try:
            res = await self.request_response(
                spoke_id, "SPOKE_RELAY",
                {"target_agent_id": agent_id, "command": "SET_AGENT_ID",
                 "data": {"agent_id": desired, "install_uuid": install_uuid}},
                timeout=20.0)
            rdata = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
            rdata = rdata if isinstance(rdata, dict) else {}
            message = str(rdata.get("message") or rdata.get("error") or "")
            if rdata.get("status") == "SUCCESS":
                # Keep the base so a later tenant change prefixes it afresh.
                self.state.system_state.setdefault("agent_base_ids", {})[install_uuid] = base
                self.state._mark_dirty()
                st["renamed"][install_uuid] = desired
                self.record_spoke_event(spoke_id, "agent_renamed",
                                        f"agent {agent_id} → {desired}")
            elif "unknown command" in message.lower():
                st["unsupported"].add(install_uuid)
                logger.info("[identity] agent %s cannot be renamed (older agent)", agent_id)
            else:
                logger.warning("[identity] rename of agent %s to %s failed: %s",
                               agent_id, desired, message or rdata)
        except Exception as e:  # noqa: BLE001 - best effort; retried after RENAME_RETRY_S
            logger.info("[identity] rename of agent %s to %s not delivered: %s",
                        agent_id, desired, e)
        finally:
            st["inflight"].discard(install_uuid)
