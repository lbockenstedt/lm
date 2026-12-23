"""NetBox staleness-sweep subsystem for the Hub.

Mirrors ``realtime_ipam_nac_sync.py``: a self-contained, named subsystem gathered
here as a **mixin** so the Hub class body shrinks with zero call-site change.
``api.py`` routes call ``hub.run_staleness_sweep_all()`` /
``hub.run_staleness_sweep_loop()`` — all of which resolve via inheritance once
``StalenessSweepMixin`` is added to ``LabManagerHub`` bases. The method bodies
take ``self`` and use the same state/spoke helpers as the other syncs.

The sweep is **cluster-wide** (not per-tenant): it asks the netbox (IPAM) spoke
to run ``NETBOX_STALENESS_SWEEP``, which ages out sync-owned NetBox objects —
devices/VMs not seen for ``stale_days`` → status offline + ``decommissioned_at``;
offline + ``decommissioned_at`` older than ``delete_days`` → deleted (IPs free
automatically); unassigned stale IPs → freed. Objects with no ``last_seen``
custom field are never swept (protects hand-managed inventory). The sweep logic
itself lives in the external netbox spoke repo (not in this tree); the hub only
schedules + relays + records the cluster-wide last-sweep status.

This module is a **leaf**: it imports only stdlib and must NOT import ``main``
or ``api`` (no back-import — that would create a cycle, since ``main`` imports
this module to pull in the mixin). Dependency direction is ``main →
staleness_sweep`` only.

Audience: Hub developers.
"""

from __future__ import annotations

# datetime for UTC timestamps; asyncio for the loop; logging; type hints.
import datetime as _dt
import asyncio
import logging
from typing import Any, Dict

# Unwrap spoke replies; shared periodic-loop runner.
from access import unwrap_spoke  # sibling leaf (no main/api back-import)
from sync_loop import run_sync_loop  # sibling leaf

# Log to the hub's logger.
logger = logging.getLogger("Hub")


class StalenessSweepMixin:
    """Periodically runs the NetBox staleness sweep (cluster-wide age-out of
    sync-owned devices/VMs/IPs) and records the last-run status for the WebUI.

    Config (``global_config["staleness_sweep"]``): ``enabled`` (bool),
    ``interval_seconds`` (default 3600 — hourly), ``stale_days`` (default 7),
    ``delete_days`` (default 30). Read fresh each cycle so a WebUI change takes
    effect without a restart. The thresholds are forwarded to the netbox spoke,
    which owns the actual sweep decision logic.
    #
    # The sweep is the lifecycle counterpart to the ``last_seen`` custom field
    # every sync stamps on each detection (sync_vms / sync_devices /
    # sync_access_tracker): an object the syncs keep seeing keeps its last_seen
    # refreshed and is never swept; an object that stops appearing ages out.
    """

    # Config key and the command pushed to the netbox spoke.
    _STALENESS_CFG_KEY = "staleness_sweep"
    _STALENESS_PUSH_COMMAND = "NETBOX_STALENESS_SWEEP"

    def _staleness_cfg(self) -> Dict[str, Any]:
        """Read the sweep config fresh (enabled/interval/stale_days/delete_days)."""
        # The config block from global_config, or {}.
        return (self.state.system_state.get("global_config", {})
                .get(self._STALENESS_CFG_KEY, {})) or {}

    def seed_staleness_sweep_defaults(self) -> None:
        """Seed ``global_config["staleness_sweep"]`` defaults ONCE at startup if
        the key is absent, with ``enabled=True`` so the registry's cleanup job
        actually runs (the sweep is fully wired but ``enabled`` defaults to
        False in the loop's ``cfg.get("enabled", False)``). A hub that already
        has the key set — including an explicit ``enabled=False`` — is NEVER
        overwritten; only a never-configured hub gets the defaults. Defaults:
        hourly, 7d unseen → offline + decommissioned_at, 30d → deleted (IP freed).
        Best-effort: a state/save failure is logged DEBUG and swallowed (a
        staleness config must never block startup)."""
        # Add defaults only when the key is absent; failures are logged and ignored.
        try:
            sys_state = self.state.system_state
            if sys_state is None:  # defensive — always a dict in practice
                sys_state = self.state.system_state = {}
            gc = sys_state.setdefault("global_config", {})
            # Never configured: seed defaults, mark state dirty, and log it.
            if self._STALENESS_CFG_KEY not in gc:
                gc[self._STALENESS_CFG_KEY] = {"enabled": True,
                                              "interval_seconds": 3600,
                                              "stale_days": 7,
                                              "delete_days": 30}
                self.state._mark_dirty()
                logger.info("staleness_sweep: seeded defaults (enabled=True, "
                            "hourly, 7d→offline, 30d→delete) — registry cleanup "
                            "job now active; disable in Setup→Staleness Sweep")
        except Exception as e:
            logger.debug("staleness_sweep: seed defaults skipped: %s", e)

    def _staleness_interval(self) -> float:
        """Seconds between scheduled sweeps. Clamp >= 60 so a bad config can't
        hot-loop the hub. Default 3600 (hourly)."""
        # Configured interval, or hourly when invalid.
        try:
            n = int(self._staleness_cfg().get("interval_seconds", 3600))
        except (TypeError, ValueError):
            n = 3600
        # At least 60 seconds.
        return max(60.0, float(n))

    def _staleness_thresholds(self) -> Dict[str, int]:
        """Forwarded to the spoke: {stale_days, delete_days}. Clamp each to
        >= 1; defaults 7 / 30."""
        # Read config once.
        cfg = self._staleness_cfg()
        def _pos(key: str, default: int) -> int:
            """Return config value key as a positive int, using default when missing or invalid."""
            # Bad values fall back to the default.
            try:
                v = int(cfg.get(key, default))
            except (TypeError, ValueError):
                v = default
            return max(1, v)
        # Both thresholds, clamped.
        return {"stale_days": _pos("stale_days", 7),
                "delete_days": _pos("delete_days", 30)}

    async def run_staleness_sweep_all(self) -> Dict[str, Any]:
        """Run one cluster-wide NetBox staleness sweep and record its status.

        Returns ``{status, scanned, decommissioned, deleted, ip_freed, errors,
        message, per_tenant, last_sync_ts}``. Idempotent + best-effort: an IPAM
        outage yields an 'error' status, never an unhandled exception (the
        background loop depends on this).
        """
        # UTC timestamp for this run.
        now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # No IPAM spoke: record an error status and stop.
        ipam = self.get_spoke_by_type("ipam")
        if not ipam:
            logger.info("staleness sweep SKIP: NetBox (IPAM) spoke not connected")
            status = {"status": "error", "scanned": 0, "decommissioned": 0,
                      "deleted": 0, "ip_freed": 0, "errors": 0,
                      "message": "NetBox spoke not connected",
                      "per_tenant": {}, "last_sync_ts": now}
            await self.simulations_store.set_staleness_sweep_status(status)
            return status
        # Thresholds to send to the spoke.
        thresholds = self._staleness_thresholds()
        # Ask the spoke to sweep; any failure becomes an error status.
        try:
            rr = await self.request_response(
                ipam, self._STALENESS_PUSH_COMMAND, thresholds, timeout=600.0)
            # Unwrap the reply and read its counters.
            rd = unwrap_spoke(rr) if isinstance(rr, dict) else {}
            rstatus = str((rd or {}).get("status") or "").upper()
            scanned = int((rd or {}).get("scanned", 0) or 0)
            decommissioned = int((rd or {}).get("decommissioned", 0) or 0)
            deleted = int((rd or {}).get("deleted", 0) or 0)
            ip_freed = int((rd or {}).get("ip_freed", 0) or 0)
            errors = int((rd or {}).get("errors", 0) or 0)
            message = (rd or {}).get("message", "")
            per_tenant = (rd or {}).get("per_tenant", {}) or {}
            pending = (rd or {}).get("ownership_pending", [])
            if not isinstance(pending, list):
                raise ValueError("Invalid NetBox ownership_pending response")
            rstate = ("error" if rstatus not in ("SUCCESS", "PARTIAL") or errors
                      else "partial" if rstatus == "PARTIAL" or pending else "success")
            # Hub-authoritative sync log: clean → INFO; errors/failure →
            # [sync-error] WARNING carrying the spoke's message so the cause
            # lands in the hub log + GET_ERROR_LOGS (ab).
            # Errors go to the error-log feed; a clean run logs at info.
            if rstate != "success":
                logger.warning("[sync-error] staleness-sweep status=%s scanned=%d "
                               "decommissioned=%d deleted=%d ip_freed=%d errors=%d — %s",
                               rstate, scanned, decommissioned, deleted, ip_freed,
                               errors, message or "NetBox error")
            else:
                logger.info("staleness sweep: scanned=%d decommissioned=%d deleted=%d "
                            "ip_freed=%d", scanned, decommissioned, deleted, ip_freed)
            # Status record for the WebUI.
            status = {"status": rstate, "scanned": scanned,
                      "decommissioned": decommissioned, "deleted": deleted,
                      "ip_freed": ip_freed, "errors": errors,
                      "message": message or ("sweep complete" if rstate == "success"
                                              else "NetBox sweep incomplete"),
                      "ownership_pending_count": len(pending),
                      "per_tenant": per_tenant, "last_sync_ts": now}
        # Exception: log it and record an error status.
        except Exception as e:
            logger.warning("[sync-error] staleness-sweep failed: %s", e)
            status = {"status": "error", "scanned": 0, "decommissioned": 0,
                      "deleted": 0, "ip_freed": 0, "errors": 0,
                      "message": str(e), "per_tenant": {}, "last_sync_ts": now}
        # Persist the status and return it.
        await self.simulations_store.set_staleness_sweep_status(status)
        return status

    async def run_staleness_sweep_loop(self):
        """Periodically run the NetBox staleness sweep per the configured
        interval (default hourly).

        Reads the config fresh each cycle (enabled / interval / stale_days /
        delete_days) so a WebUI change takes effect without a restart. Disabled
        → short sleep + re-check. Skips a cycle entirely if the IPAM (netbox)
        spoke is offline. Staggered ~90s after startup so it doesn't
        simultaneous-fire with the other heavy syncs.
        """
        def _guard() -> bool:
            """Return True when the sweep is enabled and an IPAM spoke is connected."""
            # Both conditions are required.
            return bool(self._staleness_cfg().get("enabled", False)
                        and self.get_spoke_by_type("ipam"))

        def _delay() -> float:
            """Return seconds until the next cycle: the interval, or 60 while disabled."""
            # Use the configured interval only while enabled.
            enabled = self._staleness_cfg().get("enabled", False)
            return self._staleness_interval() if enabled else 60

        # stagger 90s: let spokes connect; stagger after the other syncs
        await run_sync_loop(stagger=90, guard=_guard,
                            body=self.run_staleness_sweep_all, delay=_delay,
                            error_label="staleness-sweep loop cycle failed")