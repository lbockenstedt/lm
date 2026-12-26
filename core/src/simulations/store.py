"""JSON-backed, per-tenant store for Client-Sim config the LM hub owns.

The spoke remains the runtime source of truth (it actually runs the sims,
talks to Proxmox/Central, etc.). This store is what the Simulations UI reads
back without a spoke round-trip, and what the hub pushes down to the spoke via
``CS_CONFIG_UPDATE`` on every write (see routes.py ``_push_config``).

Persisted to ``simulations_store.json`` in the hub data dir with atomic saves.
Encrypted at rest with ``hub_encryption`` (Fernet) — this file holds onboarding
PSKs, per-tenant GitHub tokens, and Central API cluster creds, so it must not
sit on disk in cleartext. A pre-encryption plaintext file is migrated on the
first load (accepted once, then re-encrypted on the next save).
"""
# asyncio lock for safe concurrent writes and thread offloading.
import asyncio
# JSON serialisation of the store.
import json
# Standard-library logging.
import logging
# File paths and atomic file replacement.
import os
# Timestamps for status and learned-value records.
import time
# Type hints only.
from typing import Any, Dict, List, Optional

# Fernet encryption for the store at rest.
from security.encryption import hub_encryption

# Logger for this store.
logger = logging.getLogger("SimulationsStore")


# Default hub-config knobs seeded for a tenant that hasn't saved any yet, so a
# NEW tenant's Setup/Proxmox card shows the details instead of a blank grid.
# Values mirror the cs speak ``_DEFAULTS`` (command_queue.py) in the HUB/UI key
# form (vm_image_*; the cs speak remaps to image*_template_id). This is
# display-only: get_hub_config merges stored values over these defaults but
# does NOT persist them — the first save's GET-merge-PUT persists the full set.
# JSON-list fields (usb_vidpids/usb_ignored_vidpids/ignored_hostnames),
# repo_branch, reclone_schedule_cron, and protected_vmids are deliberately NOT
# seeded (the card placeholder displays those; protected_vmids always merges
# 1001 at the cs speak regardless).
_DEFAULT_HUB_CONFIG: Dict[str, Any] = {
    # Provisioning Behavior
    "usb_auto_provision": "off",
    "usb_missing_timeout": 60,            # minutes (cs speak ×60 → seconds)
    "usb_max_slots": 24,
    # Resource Thresholds (% — 1-hour average)
    "cpu_provision_threshold": 80,
    "cpu_delete_threshold": 90,
    "mem_provision_threshold": 80,
    "mem_delete_threshold": 90,
    # Tier classification by PCI passthrough (T1/T3 are PCI, T2 is USB). A VM
    # whose hostpciN device matches one of these VID:PIDs is that tier. Defaults
    # match the solutions-hpe originals; edited in the Hub Config card. NOT in
    # preserve-on-reset: reset restores these canonical tier IDs.
    "t1_pci_vidpids": ["1912:0015"],
    "t3_pci_vidpids": ["168c:0034"],
    # VM Templates (clone-source VMIDs + image1 mix)
    "vm_image_1_template_id": 100,
    "vm_image_2_template_id": 200,
    "vm_image_1_pct": 50,
    # Parallel Provisioning
    "reclone_concurrency": 1,
    # VMID allocation range for new sim VMs (templates excluded by the agent)
    "vmid_start": 90000,
    "vmid_end": 99999,
    # Remaining hub-owned knobs (the Hub Config card)
    "use_all_dongles": "off",
    "vm_silent_timeout": 24,
    "l1_vlan_start": 100,
    "l1_vlan_end": 199,
    # Per-tenant "Configure L1 Switches" gate (CS module setting): when "on",
    # the Simulations nav exposes the L1 Switches (Virtual Switch Board) view,
    # which connects/disconnects L1 switch ports and shows
    # `show virtual-switchboard` via the tenant's nw spoke. Hub-side only —
    # NOT pushed to the cs spoke (the VSB lives on the nw spoke).
    "configure_l1_switches": "off",
    "reclone_schedule_enabled": "off",
    # Guest-agent watchdog group
    "guest_agent_watchdog_enabled": "on",
    "guest_agent_grace_minutes": 20,
    "guest_agent_check_interval_minutes": 10,
    "guest_agent_reboot_after_minutes": 10,
    "guest_agent_reclone_after_minutes": 30,
    "watchdog_reboot_enabled": "on",
}


# Setup → Hypervisors tab config (VM actions: backup / snapshot / confirm /
# per-host overrides). Tenant-scoped, stored under the tenant's
# ``hypervisors_config`` key. Backup defaults to vzdump snapshot mode (no
# downtime). ``per_host`` maps a Proxmox hostname → a partial override of the
# same keys (your hosts aren't clustered, so backup storage differs per host).
_DEFAULT_HYPERVISORS_CONFIG: Dict[str, Any] = {
    "backup_storage": "",          # Proxmox storage id for vzdump (per-host overridable)
    "backup_mode": "snapshot",     # snapshot | suspend | stop
    "backup_keep": 3,              # keep-last=N pruning (0 = no prune)
    "snapshot_keep": 5,            # default Keep for new VM snapshot schedules (UI)
    "snapshot_prefix": "lm",       # auto-snapshot name prefix
    "confirm_destructive": True,   # confirm prompt before stop/restart/backup/snapshot-delete
    "per_host": {},                # {hostname: {backup_storage, backup_mode, backup_keep, ...}}
    # Delete-protection safeguard: unique_id strings ("<cluster>/<node>/<vmid>")
    # of VMs a Global Admin has marked non-deletable from Setup → Hypervisors.
    # Enforced as the UNION across all tenants (get_all_protected_vms) so a VM
    # protected in any tenant's config can't be deleted from any context.
    "protected_vms": [],
}


def _same_count(p: Any, count: Any) -> bool:
    """True when proposal ``p``'s count equals ``count``; a missing or
    malformed value on either side counts as different."""
    try:
        return int(p["count"]) == int(count)
    except (KeyError, TypeError, ValueError):
        return False


def _drop_published(pending: Dict[str, Any], published: Dict[str, Any]) -> None:
    """Remove each queued proposal that approving would add nothing to: its
    count equals its alert's published op, and it has no floor or the
    published one.

    A proposal with no floor is dropped on its count alone, so approving it
    can never clear a known floor. One with a floor the published value lacks
    or differs from stays queued, as approving it gives consumers that floor.
    A missing or malformed value on either side counts as different, so that
    proposal stays queued.
    """
    # Collect the matching keys first, then remove them.
    same = []
    for ak, p in pending.items():
        gv = published.get(ak)
        if not isinstance(gv, dict) or not _same_count(p, gv.get("op")):
            continue
        try:
            if p.get("floor") is None or int(p["floor"]) == int(gv["floor"]):
                same.append(ak)
        except (KeyError, TypeError, ValueError):
            pass
    for ak in same:
        del pending[ak]


class SimulationsStore:
    """Per-tenant JSON store for hub-owned Client-Sim config (see module docstring).

    All access is async + lock-guarded; every setter writes through atomically.
    Getters return defensive copies so callers can't mutate the live store.
    """

    def __init__(self, data_dir: str):
        """Load the store from simulations_store.json in data_dir."""
        # Path of the encrypted store file.
        self._path = os.path.join(data_dir, "simulations_store.json")
        # MUST be an asyncio.Lock, never a threading.Lock. Every setter holds
        # this across ``await self._asave()`` (which yields via
        # ``asyncio.to_thread``). A threading.Lock deadlocked the WHOLE hub:
        # the waiter blocks the event-loop THREAD in ``acquire()``, so the
        # holder's ``to_thread`` future can never be resumed to release it —
        # an unrecoverable stall, not a slow path. Hit in production when the
        # endpoint-sync loop gathered tenants concurrently (default
        # concurrency 8) and every tenant took the fast "spoke not connected"
        # branch, so several ``set_endpoint_sync_status`` calls overlapped.
        # asyncio.Lock makes a contending setter YIELD instead of blocking.
        self._lock = asyncio.Lock()
        # Tenant data (tenant id -> config) and re-encryption flag.
        self._data: Dict[str, Dict[str, Any]] = {}
        self._needs_rekey = False  # set when loaded via a fallback (plaintext) path
        # Set when the on-disk file EXISTED but could not be decrypted/parsed (bad
        # key, corrupt bytes, unreadable). Distinct from a legitimately absent/empty
        # file. When True, _save() REFUSES to overwrite the file so a transient
        # decrypt failure (e.g. a botched LM_FERNET_KEY rotation on deploy) can't
        # silently re-encrypt an empty store over every tenant's PSKs + tokens —
        # the next save after a failed load used to permanently destroy them.
        self._load_failed = False
        # Optional async callback ``(ref) -> token`` used to resolve a
        # ``github_token`` that is stored as a secret reference (``kv:<name>``)
        # rather than an inline value, so the token can live in Key Vault instead
        # of on disk. Injected by the hub (see main.py). When unset, or when it
        # returns None (no vault / not found), the stored value is used as-is —
        # so a self-hosted deployment with an inline token is unaffected.
        self._secret_resolver = None
        # Load existing data now.
        self._load()

    def set_secret_resolver(self, resolver) -> None:
        """Install the async ``github_token`` secret-reference resolver."""
        # Store the resolver.
        self._secret_resolver = resolver

    # ── persistence ────────────────────────────────────────────────────────
    def _load(self) -> None:
        """Load + decrypt the store. A pre-encryption plaintext file is accepted
        once as a migration and flagged for re-encryption on the next save."""
        # Read the raw file bytes; an empty file means an empty store.
        try:
            with open(self._path, "rb") as f:
                content = f.read()
            if not content:
                self._data = {}
                return
            # Decrypt and parse the JSON.
            try:
                decrypted, used_primary = hub_encryption.decrypt_with_meta(content)
                if not used_primary:
                    # Decrypted via a previous-rotation or legacy key — re-encrypt
                    # under the current primary on the next save so this file stops
                    # depending on a fallback key (same migration as state/manager).
                    self._needs_rekey = True
                    logger.warning("SimulationsStore: %s decrypted with a FALLBACK "
                                   "key; will re-encrypt under the current key on "
                                   "next save.", self._path)
                self._data = json.loads(decrypted) or {}
            except Exception:
                # One-time migration: a file written before at-rest encryption was
                # applied to this store is plaintext JSON. Accept it this once and
                # re-encrypt on the next save rather than crashing or losing the
                # tenant onboarding PSKs / tokens already persisted — UNLESS the
                # operator set LM_ALLOW_PLAINTEXT_FALLBACK=0, in which case fail
                # closed (start empty) so a botched rotation can't silently flip
                # the simulations store to a plaintext read. Same gate KeyManager
                # and StateManager apply to their stores.
                from security.encryption import plaintext_fallback_allowed
                if not plaintext_fallback_allowed():
                    logger.error(
                        "SimulationsStore: %s failed Fernet decrypt and "
                        "LM_ALLOW_PLAINTEXT_FALLBACK=0 — refusing plaintext "
                        "fallback; starting empty AND refusing to overwrite the "
                        "file (re-run rotate_fernet_key / restore LM_FERNET_KEY).",
                        self._path)
                    self._data = {}
                    self._load_failed = True
                    self._backup_undecryptable()
                    return
                # Plaintext fallback allowed: try reading the file as plain JSON.
                try:
                    with open(self._path, "r") as pf:
                        self._data = json.load(pf) or {}
                    self._needs_rekey = True
                    logger.warning("SimulationsStore: %s was plaintext "
                                   "(pre-encryption); migrating to Fernet on next "
                                   "save.", self._path)
                # Not plaintext either: start empty and protect the file.
                except Exception as exc:
                    logger.error("SimulationsStore: load failed (%s): %s — starting "
                                 "empty AND refusing to overwrite the file",
                                 self._path, exc)
                    self._data = {}
                    self._load_failed = True
                    self._backup_undecryptable()
        # No file yet: start empty.
        except FileNotFoundError:
            self._data = {}  # fresh install — legitimately absent, safe to save
        except Exception as exc:  # unreadable file, etc. — do NOT clobber it
            logger.error("SimulationsStore: load failed (%s): %s — starting empty "
                         "AND refusing to overwrite the file", self._path, exc)
            self._data = {}
            self._load_failed = True
            self._backup_undecryptable()

    def _backup_undecryptable(self) -> None:
        """Best-effort: preserve the on-disk bytes that could not be decrypted/
        parsed, so an operator can recover after fixing the key. Writes a one-time
        ``.undecryptable`` sidecar (never overwritten on repeated failed loads, so
        the FIRST-captured copy is kept)."""
        # Sidecar path for the copy.
        bak = self._path + ".undecryptable"
        try:
            # Copy the file once, if it exists and no copy exists yet.
            if os.path.exists(self._path) and not os.path.exists(bak):
                with open(self._path, "rb") as src, open(bak, "wb") as dst:
                    dst.write(src.read())
                # Restrict the copy to the owner.
                try:
                    os.chmod(bak, 0o600)
                except OSError:
                    pass
                logger.error("SimulationsStore: preserved undecryptable store at "
                             "%s for recovery", bak)
        except Exception as exc:  # noqa: BLE001 — backup is best-effort
            logger.warning("SimulationsStore: could not back up undecryptable "
                           "store (%s): %s", self._path, exc)

    def _save(self) -> None:
        """Encrypt and atomically write the store, unless the load failed."""
        if self._load_failed:
            # The on-disk store existed but could not be decrypted/parsed at load.
            # Overwriting it now would re-encrypt the empty in-memory store on top
            # of the real (recoverable) data — the exact silent-wipe this guard
            # prevents. Drop the write; fix the key / restore the file and restart.
            logger.error("SimulationsStore: NOT saving — the store failed to load "
                         "and overwriting would destroy the existing on-disk data "
                         "(%s). Restore LM_FERNET_KEY / the file, then restart.",
                         self._path)
            return
        # Encrypt the JSON and write it to a temporary file first.
        try:
            tmp = self._path + ".tmp"
            encrypted = hub_encryption.encrypt(
                json.dumps(self._data, indent=2, default=str))
            with open(tmp, "wb") as f:
                f.write(encrypted)
            # Keep the encrypted file private to the owner.
            try:
                os.chmod(tmp, 0o600)  # encrypted simulations store: not world-readable
            except OSError:
                pass
            # Atomically swap the new file into place; the key migration is now done.
            os.replace(tmp, self._path)
            self._needs_rekey = False
        # A failed save is logged; the in-memory data is kept.
        except Exception as exc:
            logger.warning("SimulationsStore: save failed (%s): %s", self._path, exc)

    async def _asave(self) -> None:
        """Async wrapper around the synchronous atomic JSON write.

        ``_save`` runs on every setter (hub-config, overrides, sync-status, psk,
        processing-mode, …) — the Simulations UI save paths. Doing the fsync'd
        atomic replace inline on the hub's asyncio loop is the same
        I/O-starvation pattern that stalled cs-svr-02's WS link (sync disk
        writes on the shared loop → 5s Request Timeout). The ``_lock`` is held
        across this await by the caller, which serializes setters (intent) and
        keeps ``_data`` stable for the worker thread; ``_save`` itself doesn't
        touch the lock. That is only safe because ``_lock`` is an
        ``asyncio.Lock`` — a contending setter yields instead of blocking the
        event-loop thread. Making it a ``threading.Lock`` deadlocks the entire
        hub (see the ``__init__`` comment)."""
        # Run the blocking save in a worker thread.
        await asyncio.to_thread(self._save)

    def _tenant(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's data dict, creating an empty one if needed."""
        # Create the tenant entry on first write.
        t = self._data.get(tenant_id)
        if t is None:
            t = {}
            self._data[tenant_id] = t
        return t

    # ── simulation / user overrides (legacy buckets, kept for compat) ──────
    async def get_user_overrides(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's legacy user-override bucket (empty if unset)."""
        # Missing tenant or bucket gives an empty dict.
        return self._data.get(tenant_id, {}).get("user_overrides", {})

    async def set_user_overrides(self, tenant_id: str, overrides: Dict[str, Any]) -> None:
        """Replace the tenant's user-override bucket and persist."""
        # Update under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["user_overrides"] = overrides
            await self._asave()

    # ── simulation.conf override content (raw INI pushed as sim_conf_override) ──
    async def set_sim_conf_content(self, tenant_id: str, content: str) -> None:
        """Store the raw simulation.conf override INI for the tenant and persist."""
        # Update under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["sim_conf_content"] = content
            await self._asave()

    async def get_sim_conf_content(self, tenant_id: str) -> str:
        """Return the stored raw simulation.conf override INI ('' if unset)."""
        # Missing content gives an empty string.
        return self._data.get(tenant_id, {}).get("sim_conf_content", "") or ""

    # ── user-overrides.conf override content (raw INI pushed as user_conf_override) ──
    # Parallel to sim_conf_content: the raw user-overrides.conf override INI the
    # Sim Config editor saves. Pushed to the spoke as ``user_conf_override``
    # (CS_CONFIG_UPDATE → configs/hub-user-overrides.conf, merged on top of the
    # repo's user-overrides.conf by sim_config.load_configs).
    async def set_user_overrides_content(self, tenant_id: str, content: str) -> None:
        """Store the raw user-overrides.conf override INI for the tenant and persist."""
        # Update under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["user_overrides_content"] = content
            await self._asave()

    async def get_user_overrides_content(self, tenant_id: str) -> str:
        """Return the stored raw user-overrides.conf override INI ('' if unset)."""
        # Missing content gives an empty string.
        return self._data.get(tenant_id, {}).get("user_overrides_content", "") or ""

    # JSON-list fields that hold real certified/ignored data — PRESERVED across
    # a "reset to default" (resetting the knobs must NOT de-certify the tenant's
    # dongles or wipe the ignored-host list; those are managed on the USB page).
    # Hub-config keys kept when the knobs are reset.
    _HUB_CONFIG_PRESERVE_ON_RESET = (
        "usb_vidpids", "usb_ignored_vidpids", "ignored_hostnames",
    )

    # ── hub-config (usb provisioning / vm images / reclone knobs) ──────────
    async def get_hub_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return ``{hub_config_enabled, hub_config}`` for the tenant.

        Seeds ``_DEFAULT_HUB_CONFIG`` for fields the tenant hasn't stored so a
        new tenant sees the details (stored values win). Display-only — not
        persisted here; the first save's GET-merge-PUT persists the full set.
        """
        # Defaults first, then the tenant's stored values on top.
        t = self._data.get(tenant_id, {})
        stored = t.get("hub_config") or {}
        merged = dict(_DEFAULT_HUB_CONFIG)
        merged.update(stored)
        # Return the enabled flag and merged knobs.
        return {"hub_config_enabled": bool(t.get("hub_config_enabled", False)),
                "hub_config": merged}

    async def set_hub_config(self, tenant_id: str, enabled: bool,
                             hub_config: Dict[str, Any]) -> None:
        """Set the hub-config enabled flag + knob dict for the tenant and persist."""
        # Update both fields under the lock and save.
        async with self._lock:
            t = self._tenant(tenant_id)
            t["hub_config_enabled"] = bool(enabled)
            t["hub_config"] = hub_config or {}
            await self._asave()

    async def get_hypervisors_config(self, tenant_id: str) -> Dict[str, Any]:
        """Setup → Hypervisors config for the tenant (backup/snapshot/per-host/
        confirm). Seeds ``_DEFAULT_HYPERVISORS_CONFIG`` for unset fields (stored
        values win). ``effective_for(hostname)`` merge happens at command time."""
        # Defaults first, then stored values; per-host overrides are copied.
        t = self._data.get(tenant_id, {})
        stored = t.get("hypervisors_config") or {}
        merged = dict(_DEFAULT_HYPERVISORS_CONFIG)
        merged.update(stored)
        merged["per_host"] = dict(stored.get("per_host") or {})
        return merged

    def get_all_protected_vms(self) -> set:
        """Union of every tenant's ``protected_vms`` (unique_id strings) — the
        delete-protection safeguard. A VM protected in ANY tenant's Setup →
        Hypervisors is protected EVERYWHERE, so a delete can't be bypassed by
        acting under a different tenant (e.g. an all-tenants admin view). Sync
        + unlocked read mirrors ``get_hypervisors_config``; the set is small
        and deletes are rare."""
        # Collect protected VM ids from every tenant's config.
        protected: set = set()
        for t in self._data.values():
            # Skip malformed tenant entries.
            if not isinstance(t, dict):
                continue
            # The tenant's protected list, if present and well-formed.
            cfg = t.get("hypervisors_config") or {}
            vms = cfg.get("protected_vms") if isinstance(cfg, dict) else None
            if isinstance(vms, list):
                protected.update(str(x) for x in vms if x)
        return protected

    async def set_hypervisors_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Persist the tenant's Hypervisors config (full GET-merge-PUT from the UI)."""
        # Replace the config under the lock and save.
        async with self._lock:
            t = self._tenant(tenant_id)
            t["hypervisors_config"] = cfg or {}
            await self._asave()

    async def reset_hub_config(self, tenant_id: str) -> Dict[str, Any]:
        """Reset the tenant's Setup/Proxmox knobs to ``_DEFAULT_HUB_CONFIG``,
        preserving the certified/ignored USB vidpid lists + ignored-hostname list
        (real data managed on the USB page, not factory knobs) and the current
        ``hub_config_enabled`` flag. The returned ``hub_config`` carries an
        explicit value for every visible knob (incl. empties for protected_vmids
        / repo_branch / reclone_schedule_cron) so a push clears the spoke's prior
        user values too — the spoke's _apply_hub_config only sets present keys,
        so absent keys would otherwise linger. Returns
        ``{hub_config_enabled, hub_config}`` for the caller to push."""
        # Under the lock: keep the preserved lists and start from the defaults.
        async with self._lock:
            t = self._tenant(tenant_id)
            stored = t.get("hub_config") or {}
            preserved = {k: stored.get(k, "[]") for k in self._HUB_CONFIG_PRESERVE_ON_RESET}
            new_cfg = dict(_DEFAULT_HUB_CONFIG)
            # Explicit empties for visible fields not in _DEFAULT_HUB_CONFIG so
            # the spoke clears any user-set value (placeholder display on reset).
            new_cfg.update({
                "protected_vmids": "",
                "repo_branch": "",
                "reclone_schedule_cron": "",
            })
            # Put the preserved lists back, store and save.
            new_cfg.update(preserved)
            t["hub_config"] = new_cfg
            await self._asave()
            # Return the new config for pushing to the spoke.
            return {"hub_config_enabled": bool(t.get("hub_config_enabled", False)),
                    "hub_config": dict(new_cfg)}

    # ── central API config (mode + cluster creds) ──────────────────────────
    async def get_central_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Central API config (mode + cluster creds)."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("central_config", {})

    async def set_central_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Central API config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["central_config"] = cfg or {}
            await self._asave()

    # ── central sites config (Setup → Central API / Central) ────────────────
    async def get_central_sites_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Central sites config."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("central_sites_config", {})

    async def set_central_sites_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Central sites config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["central_sites_config"] = cfg or {}
            await self._asave()

    # ── Mist API config (token + org id + region host) ──────────────────────
    # Mirrors central_config. In centralized mode the HUB holds the Mist creds
    # and polls Mist itself; in distributed mode a spoke holds them. See
    # mist_api_is_centralized below.

    async def get_mist_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Mist API config (token + org id + host)."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("mist_config", {})

    async def set_mist_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Mist API config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["mist_config"] = cfg or {}
            await self._asave()

    # ── Mist sites config (Setup → Mist API / Mist) ─────────────────────────
    # Mirrors central_sites_config: site_mappings + monitored_checks +
    # hardware_checks (+ sim_quotas rides here too).

    async def get_mist_sites_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Mist sites config."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("mist_sites_config", {})

    async def set_mist_sites_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Mist sites config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["mist_sites_config"] = cfg or {}
            await self._asave()

    # ── Central On-Prem API config (a SECOND, independent Aruba Central instance
    # pointing at an on-prem appliance — same ArubaClient/API as cloud Central,
    # just a separate config slot so the two never overwrite each other). Mirrors
    # central_config; the poller (CentralHubPoller instance="central_on_prem")
    # reads this slot and writes hub.central_on_prem_hub_status.
    async def get_central_on_prem_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Central On-Prem API config (mode + cluster creds)."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("central_on_prem_config", {})

    async def set_central_on_prem_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Central On-Prem API config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["central_on_prem_config"] = cfg or {}
            await self._asave()

    # ── Central On-Prem sites config (Setup → Central On-Prem API / Central
    # On-Prem). Mirrors central_sites_config: site_mappings + monitored_checks +
    # hardware_checks + sim_quotas + site_min_clients — fully independent from
    # the cloud Central sites config so the two instances don't share mappings.
    async def get_central_on_prem_sites_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's Central On-Prem sites config."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("central_on_prem_sites_config", {})

    async def set_central_on_prem_sites_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's Central On-Prem sites config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["central_on_prem_sites_config"] = cfg or {}
            await self._asave()

    # ── adaptive harvest controller state (design doc §9) ────────────────────
    # Per-tenant {quota_key: {target, floor, mode, last_change}} — the running
    # state of the min/max ramp-decay-learn controller. Small (tens of quotas).
    async def get_adaptive_state(self, tenant_id: str) -> Dict[str, Any]:
        """Return a copy of the tenant's adaptive-controller state per quota."""
        # Copy so callers cannot change the stored state; non-dicts give an empty dict.
        v = self._data.get(tenant_id, {}).get("adaptive_quota_state")
        return dict(v) if isinstance(v, dict) else {}

    async def set_adaptive_state(self, tenant_id: str, state: Dict[str, Any]) -> None:
        """Replace the tenant's adaptive-controller state and persist it."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["adaptive_quota_state"] = dict(state) if isinstance(state, dict) else {}
            await self._asave()

    # ── knob-floor learner state (config-value learner) ──────────────────────
    # Per-tenant {quota_key: {values, floors, active, mode, last_change}} — the
    # running state of the coordinate-descent floor search over a sim's
    # [simulation] intensity knobs (SIM_KNOBS). Separate from adaptive_state so
    # the count controller and the knob learner never clobber each other.
    async def get_knob_learn_state(self, tenant_id: str) -> Dict[str, Any]:
        """Return a copy of the tenant's knob-learner state per quota."""
        # Copy so callers cannot change the stored state; non-dicts give an empty dict.
        v = self._data.get(tenant_id, {}).get("knob_learn_state")
        return dict(v) if isinstance(v, dict) else {}

    async def set_knob_learn_state(self, tenant_id: str, state: Dict[str, Any]) -> None:
        """Replace the tenant's knob-learner state and persist it."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["knob_learn_state"] = dict(state) if isinstance(state, dict) else {}
            await self._asave()

    # ── known-good operating points (per tenant, per ALERT) ───────────────────
    # The captured stable snapshot the operator sees ("exactly what it took") and
    # that a Reset-to-known-good restores to. Keyed per ALERT (alert_type:alert_id
    # — no site, so it's shared across a tenant's sites): ``{count, clients,
    # knobs, time_to_stable_s, achieved_at, buffer}`` (see
    # sim_quota.known_good_from_state), plus ``proposal_checked`` once the
    # adaptive controller has queued its global proposal. Recorded when a
    # learning-ON quota reaches phase==stable; a copy is proposed to the global
    # pending queue for admin approval.
    async def get_known_good(self, tenant_id: str) -> Dict[str, Any]:
        """Return a copy of the tenant's known-good records, keyed per alert."""
        # Copy so callers cannot change the stored state; non-dicts give an empty dict.
        v = self._data.get(tenant_id, {}).get("known_good")
        return dict(v) if isinstance(v, dict) else {}

    async def set_known_good(self, tenant_id: str, mapping: Dict[str, Any]) -> None:
        """Replace the tenant's known-good records and persist them."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["known_good"] = dict(mapping) if isinstance(mapping, dict) else {}
            await self._asave()

    # ── realtime alert rules (per-tenant; the AlertEngine matches on these) ─────
    async def get_alert_rules(self, tenant_id: str) -> List[Dict[str, Any]]:
        """[{id, name, source, recipients:[...], enabled}] — the tenant's realtime
        alert-routing rules (dashboard_check / vm_offline / quota_unmet /
        spoke_offline → recipients)."""
        # Copy of the list (empty if unset).
        return list(self._data.get(tenant_id, {}).get("alert_rules", []) or [])

    async def set_alert_rules(self, tenant_id: str, rules: List[Dict[str, Any]]) -> None:
        """Replace the tenant's realtime alert rules and persist them."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["alert_rules"] = list(rules or [])
            await self._asave()

    # ── shared alert/insight history (GLOBAL — all tenants + system defaults) ──
    # A single hub-wide catalog of every Central alert/insight NAME ever observed,
    # so the Sim-Quota "Alert / Insight ID" picker can offer them BEFORE they fire
    # again — a quota has to be set while the alert is quiet (chicken/egg). Stored
    # under a reserved top-level key (NOT tenant-scoped: tenant ids never take this
    # form), so it is shared by every tenant's Config → Sim Quotas AND the
    # superadmin Setup → Simulations defaults. Keyed "{type}:{id}".
    _AIH_KEY = "__alert_insight_history__"

    async def get_alert_insight_history(self) -> List[Dict[str, Any]]:
        """Return the shared alert/insight history as a list of
        {type, id, name, site, source, first_seen, last_seen, count}. Legacy
        entries written before ``count`` existed default to 1; entries written
        before ``source`` existed (all pre-Mist rows are Aruba Central) default
        to ``source="central"`` so the picker can prefix them ``Central:``."""
        # No history yet: empty list.
        hist = self._data.get(self._AIH_KEY)
        if not isinstance(hist, dict):
            return []
        # Copy each valid entry, filling defaults for older entries.
        out = []
        for v in hist.values():
            if not isinstance(v, dict):
                continue
            row = dict(v)
            row.setdefault("count", 1)
            row.setdefault("source", "central")
            out.append(row)
        return out

    async def record_alert_insight_seen(self, items: List[Dict[str, Any]]) -> int:
        """Upsert observed alerts/insights into the shared history. Each item:
        {type: 'alert'|'insight', id|name, site?, source?}. ``source`` is
        ``'central'`` or ``'mist'`` (which product observed it — defaults to
        ``'central'`` for legacy/missing so the picker can prefix it). Returns
        the count of NEW entries. Persists only when a new entry is added or a
        name/source changes (last_seen alone updates in memory), so routine
        browse polls don't rewrite the store."""
        # Nothing to record.
        if not items:
            return 0
        # Timestamp and new-entry counter.
        now = time.time()
        added = 0
        # Under the lock, get or create the shared history dict.
        async with self._lock:
            hist = self._data.get(self._AIH_KEY)
            if not isinstance(hist, dict):
                hist = {}
                self._data[self._AIH_KEY] = hist
            # Only save when something meaningful changed.
            changed = False
            # Upsert each observed item.
            for it in items:
                try:
                    # Normalise the type (alert unless insight).
                    typ = str((it or {}).get("type") or "alert").strip().lower()
                    if typ not in ("alert", "insight"):
                        typ = "alert"
                    # Identifier (id or name); skip items without one.
                    ident = str((it or {}).get("id") or (it or {}).get("name") or "").strip()
                    if not ident:
                        continue
                    # Display name, site and source (central unless mist).
                    name = str((it or {}).get("name") or ident).strip()
                    site = str((it or {}).get("site") or "").strip()
                    source = str((it or {}).get("source") or "central").strip().lower()
                    if source not in ("central", "mist"):
                        source = "central"
                    # Optional enrichment: present from the rich browse objects,
                    # absent from the poller's count-only path. Stored when known,
                    # backfilled if a later observation supplies it.
                    extra = {}
                    for fld in ("category", "severity", "device_type"):
                        val = str((it or {}).get(fld) or "").strip()
                        if val:
                            extra[fld] = val
                    # History key, and any existing entry for it.
                    key = f"{typ}:{ident}"
                    entry = hist.get(key)
                    # New item: add it with first/last seen times and a count of 1.
                    if entry is None:
                        hist[key] = {"type": typ, "id": ident, "name": name,
                                     "site": site, "source": source,
                                     "first_seen": now, "last_seen": now,
                                     "count": 1, **extra}
                        added += 1
                        changed = True
                    else:
                        entry["last_seen"] = now  # in-memory; not worth a write alone
                        # Occurrence count bumps on EVERY sighting, but in memory
                        # only — like last_seen, it rides along on a write that
                        # happens for another reason (new entry / name / enrichment
                        # change) rather than triggering one itself, so a steady
                        # poll adds no disk churn. Approximate across restarts.
                        entry["count"] = int(entry.get("count") or 1) + 1
                        # Save a name change.
                        if name and entry.get("name") != name:
                            entry["name"] = name
                            changed = True
                        # Lazy one-time migration: pre-Mist entries have no
                        # ``source`` — backfill "central" (all existing rows are
                        # Aruba) and persist once. Also fix an observed source
                        # drift (rare; an id re-seen from a different product).
                        if entry.get("source") != source:
                            entry["source"] = source
                            changed = True
                        for fld, val in extra.items():  # backfill enrichment seen later
                            if entry.get(fld) != val:
                                entry[fld] = val
                                changed = True
                # A malformed item is skipped.
                except Exception:  # noqa: BLE001 — never let telemetry recording throw
                    continue
            # Save once if anything changed.
            if changed:
                await self._asave()
        return added

    # ── github config (Setup → GitHub: per-spoke repo + token) ───────────────
    async def get_github_config(self, tenant_id: str, resolve: bool = False) -> Dict[str, Any]:
        """Return the tenant's GitHub config (per-spoke repo + token).

        With ``resolve=True`` and a ``github_token`` stored as a secret reference
        (``kv:<name>``), the real token is fetched (from Key Vault) and injected
        into the returned copy — the on-disk file keeps only the reference.
        Callers that merely display/mask/merge-and-save the config MUST leave
        ``resolve`` False so the reference is preserved on disk; only callers that
        actually contact GitHub pass True. If a reference can't be resolved (no
        vault, not found), the stored value is returned unchanged so nothing
        breaks, and an inline token (self-hosted, no vault) is always returned
        as-is."""
        # The stored config; without resolve, return it as is.
        cfg = self._data.get(tenant_id, {}).get("github_config", {})
        if not resolve:
            return cfg
        # Resolve a Key Vault reference when a resolver is installed.
        tok = (cfg or {}).get("github_token") or ""
        if tok.startswith("kv:") and self._secret_resolver is not None:
            try:
                resolved = await self._secret_resolver(tok)
            # Resolver failures leave the reference in place.
            except Exception:  # noqa: BLE001
                resolved = None
            # Return a copy with the real token (the stored config keeps the reference).
            if resolved:
                cfg = {**cfg, "github_token": resolved}
        return cfg

    async def set_github_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's GitHub config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["github_config"] = cfg or {}
            await self._asave()

    # ── config Source of Truth (Config screen: Hub vs GitHub) ────────────────
    async def get_source_of_truth(self, tenant_id: str) -> str:
        """Where the tenant's simulation.conf / user-overrides.conf are owned:
        'hub'  = the hub stores the full files; the GitHub repo copy is ignored
                 and can never revert them (fully hub-owned).
        'github' = the GitHub repo is authoritative; edits require an API key and
                 are committed+pushed back. Default 'github' (preserves the
                 pre-feature behavior where the repo file is the base)."""
        # Anything other than "hub" means GitHub.
        val = self._data.get(tenant_id, {}).get("source_of_truth")
        return "hub" if val == "hub" else "github"

    async def set_source_of_truth(self, tenant_id: str, source: str) -> None:
        """Persist the tenant's config source of truth ('hub' | 'github')."""
        # Store the normalised value under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["source_of_truth"] = "hub" if source == "hub" else "github"
            await self._asave()

    # ── security config (Setup → Security: spoke-local dashboard auth) ──────
    async def get_security_config(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's spoke-local dashboard security config."""
        # Missing config gives an empty dict.
        return self._data.get(tenant_id, {}).get("security_config", {})

    async def set_security_config(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's security config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["security_config"] = cfg or {}
            await self._asave()

    # ── NetBox → CPPM endpoint-sync last-run status (Setup → NAC) ──
    # Per-tenant result of the most recent endpoint sync cycle (background loop
    # or on-demand "Sync now"). Persisted so the UI still shows the last run
    # after a hub restart. Shape: {status, pushed, errors, message,
    # last_sync_ts, tenant_name, endpoints_total}.
    async def get_endpoint_sync_status(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's last endpoint-sync status (empty if never run)."""
        # Copy; missing status gives an empty dict.
        return dict(self._data.get(tenant_id, {}).get("endpoint_sync", {}))

    async def set_endpoint_sync_status(self, tenant_id: str,
                                       status: Dict[str, Any]) -> None:
        """Replace the tenant's endpoint-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["endpoint_sync"] = status or {}
            await self._asave()

    def get_all_endpoint_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant that has a recorded sync.

        Synchronous (no I/O beyond the in-memory dict) so the status route can
        call it directly without ``await``; persistence already happened on
        each ``set_endpoint_sync_status`` write.
        """
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("endpoint_sync")
            if st:
                out[tid] = dict(st)
        return out

    async def set_vm_sync_status(self, tenant_id: str,
                                 status: Dict[str, Any]) -> None:
        """Replace the tenant's VM-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["vm_sync"] = status or {}
            await self._asave()

    def get_all_vm_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant with a recorded VM sync.

        Synchronous — persistence happened on each ``set_vm_sync_status`` write.
        """
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("vm_sync")
            if st:
                out[tid] = dict(st)
        return out

    async def set_fw_discovery_sync_status(self, tenant_id: str,
                                            status: Dict[str, Any]) -> None:
        """Replace the tenant's firewall-discovery-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["fw_discovery_sync"] = status or {}
            await self._asave()

    def get_all_fw_discovery_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant with a recorded firewall-discovery sync.

        Synchronous — persistence happened on each ``set_fw_discovery_sync_status`` write.
        """
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("fw_discovery_sync")
            if st:
                out[tid] = dict(st)
        return out

    # ── Firewall-discovery per-source "last non-empty tenants" (reconciliation) ─
    # A source going from nonempty→empty for a tenant (e.g. its last DHCP lease
    # expired, or discovery was disabled) must still push an empty replace=True
    # so the sink deletes the now-stale devices — but the cycle that discovers
    # a tenant has zero current records for a source NEVER calls
    # ``_fw_push_tenant`` for that tenant (there's nothing to attribute it from),
    # so without tracking which tenants a source previously pushed non-empty
    # data for, those stale NetBox devices would never get cleaned up. This is
    # a tiny, direct, explicitly-written record (not inferred from
    # ``fw_discovery_sync`` status history, which conflates attempts across
    # multiple sources and successful vs. failed cycles) — persisted under the
    # global key, keyed by source label, so it survives a hub restart.
    async def get_fw_discovery_last_nonzero_tenants(self, source_label: str) -> List[str]:
        """Tenant ids this source pushed a NON-EMPTY device set for, as of its
        last successful (no pull errors) cycle."""
        # Tracked map per source; copy this source's list.
        tracked = self._global().get("fw_discovery_last_nonzero_tenants") or {}
        return list(tracked.get(source_label) or [])

    async def set_fw_discovery_last_nonzero_tenants(self, source_label: str,
                                                    tenant_ids: List[str]) -> None:
        """Record which tenants this source last pushed a non-empty device set for, and persist."""
        # Under the lock, get or create the tracking map in the global section.
        async with self._lock:
            g = self._global()
            tracked = g.setdefault("fw_discovery_last_nonzero_tenants", {})
            # Store the de-duplicated, sorted tenant list and save.
            tracked[source_label] = sorted(set(tenant_ids or []))
            await self._asave()

    async def set_nw_discovery_sync_status(self, tenant_id: str,
                                           status: Dict[str, Any]) -> None:
        """Replace the tenant's nw-discovery-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["nw_discovery_sync"] = status or {}
            await self._asave()

    def get_all_nw_discovery_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant with a recorded nw-discovery sync."""
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("nw_discovery_sync")
            if st:
                out[tid] = dict(st)
        return out

    async def set_truenas_discovery_sync_status(self, tenant_id: str,
                                                status: Dict[str, Any]) -> None:
        """Replace the tenant's truenas-discovery-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["truenas_discovery_sync"] = status or {}
            await self._asave()

    def get_all_truenas_discovery_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant with a recorded truenas-discovery sync."""
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("truenas_discovery_sync")
            if st:
                out[tid] = dict(st)
        return out

    async def set_realtime_nac_sync_status(self, tenant_id: str,
                                           status: Dict[str, Any]) -> None:
        """Replace the tenant's realtime-NAC-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["realtime_nac_sync"] = status or {}
            await self._asave()

    def get_all_realtime_nac_sync_status(self) -> Dict[str, Dict[str, Any]]:
        """Return {tenant_id: status} for every tenant with a recorded realtime-NAC sync.

        Synchronous — persistence happened on each ``set_realtime_nac_sync_status`` write.
        """
        # Collect status from every tenant, skipping the global entry.
        out: Dict[str, Dict[str, Any]] = {}
        for tid, t in self._data.items():
            if tid == self._GLOBAL_KEY:
                continue
            st = t.get("realtime_nac_sync")
            if st:
                out[tid] = dict(st)
        return out

    # ── onboarding PSKs (hub mints; the active one is pushed to the spoke) ──
    async def get_psks(self, tenant_id: str) -> List[str]:
        """Return a copy of the tenant's onboarding PSK list."""
        # Copy so callers cannot change the stored list.
        return list(self._data.get(tenant_id, {}).get("onboarding_psks", []))

    async def add_psk(self, tenant_id: str, psk: str) -> None:
        """Add an onboarding PSK to the tenant (idempotent) and persist."""
        # Under the lock, append the PSK if missing and save.
        async with self._lock:
            t = self._tenant(tenant_id)
            psks = list(t.get("onboarding_psks", []))
            if psk not in psks:
                psks.append(psk)
            t["onboarding_psks"] = psks
            await self._asave()

    async def remove_psk(self, tenant_id: str, psk: str) -> bool:
        """Remove an onboarding PSK from the tenant; return True if it was present."""
        # Under the lock, remove the PSK if present and save.
        async with self._lock:
            t = self._tenant(tenant_id)
            psks = list(t.get("onboarding_psks", []))
            if psk in psks:
                psks.remove(psk)
                t["onboarding_psks"] = psks
                await self._asave()
                return True
            # The PSK was not stored.
            return False

    def tenant_ids(self) -> list:
        """Every tenant id with a record in the store — used by the hub-side
        Central poller to find centralized-mode tenants to poll."""
        # Every top-level key, as a list.
        return list(self._data.keys())

    # ── processing modes (central_api / teams / email → centralized|distributed) ──
    async def get_processing_modes(self, tenant_id: str) -> Dict[str, str]:
        """Return a copy of the tenant's processing modes (feature -> centralized/distributed)."""
        # Copy; missing modes give an empty dict.
        return dict(self._data.get(tenant_id, {}).get("processing_modes", {}))

    @staticmethod
    def central_api_is_centralized(modes: Optional[Dict[str, Any]]) -> bool:
        """Whether the tenant's Central API is processed centrally (the HUB polls
        Aruba Central itself — no spoke required). DEFAULTS to centralized: only an
        explicit ``central_api == "distributed"`` opts out (a spoke holds the creds
        and does the polling). Unset / blank / unknown → centralized, so a hub with
        a Central config shows its checks with zero spokes assigned."""
        # Anything other than "distributed" counts as centralized.
        return str((modes or {}).get("central_api") or "").strip().lower() != "distributed"

    @staticmethod
    def mist_api_is_centralized(modes: Optional[Dict[str, Any]]) -> bool:
        """Whether the tenant's Mist API is processed centrally (the HUB polls
        Juniper Mist itself — no spoke required). DEFAULTS to centralized, mirroring
        ``central_api_is_centralized``: only an explicit ``mist_api == "distributed"``
        opts out (a spoke holds the token/org and does the polling). Unset / blank /
        unknown → centralized, so a hub with a Mist config shows its checks with
        zero spokes assigned."""
        # Anything other than "distributed" counts as centralized.
        return str((modes or {}).get("mist_api") or "").strip().lower() != "distributed"

    @staticmethod
    def central_on_prem_api_is_centralized(modes: Optional[Dict[str, Any]]) -> bool:
        """Whether the tenant's Central On-Prem API is processed centrally (the
        HUB polls the on-prem Aruba Central appliance itself — no spoke required).
        DEFAULTS to centralized, mirroring ``central_api_is_centralized``: only an
        explicit ``central_on_prem_api == "distributed"`` opts out (a spoke holds
        the creds and does the polling). Unset / blank / unknown → centralized."""
        # Anything other than "distributed" counts as centralized.
        return str((modes or {}).get("central_on_prem_api") or "").strip().lower() != "distributed"

    async def set_processing_mode(self, tenant_id: str, feature: str, value: str) -> None:
        """Set one feature's processing mode for the tenant and persist."""
        # Under the lock, update a copy of the modes and save.
        async with self._lock:
            t = self._tenant(tenant_id)
            modes = dict(t.get("processing_modes", {}))
            modes[feature] = value
            t["processing_modes"] = modes
            await self._asave()

    # ── scheduled email report config (Setup → Notifications → Email Reports) ──
    async def get_email_report(self, tenant_id: str) -> Dict[str, Any]:
        """{enabled, sections:{checks,clients}, schedule:{freq,dow,dom,hour},
        recipients:[...], last_sent} — the scheduled health-report config."""
        # Copy; missing config gives an empty dict.
        return dict(self._data.get(tenant_id, {}).get("email_report", {}))

    # ── notifications (smtp / teams / email) ───────────────────────────────
    async def get_notifications(self, tenant_id: str) -> Dict[str, Any]:
        """Return a copy of the tenant's notification config (SMTP / Teams / email)."""
        # Copy; missing config gives an empty dict.
        return dict(self._data.get(tenant_id, {}).get("notifications", {}))

    async def set_notifications(self, tenant_id: str, cfg: Dict[str, Any]) -> None:
        """Replace the tenant's notification config and persist."""
        # Replace under the lock and save.
        async with self._lock:
            self._tenant(tenant_id)["notifications"] = cfg or {}
            await self._asave()

    # ── /settings bundle (processing_modes + notifications) ────────────────
    async def get_settings(self, tenant_id: str) -> Dict[str, Any]:
        """Return the tenant's processing modes and notifications together."""
        # Combine both getters into one bundle.
        return {"processing_modes": await self.get_processing_modes(tenant_id),
                "notifications": await self.get_notifications(tenant_id)}

    # ── platform-wide (superadmin) global config ───────────────────────────
    # Stored under a reserved "__global__" key so it sits alongside (but never
    # collides with) the per-tenant dicts. Mirrors the cs source store.py
    # _load_global_config / get_global_usb_vidpids (superadmin.py:589-658).
    # Reserved top-level key for platform-wide settings.
    _GLOBAL_KEY = "__global__"

    def _global(self) -> Dict[str, Any]:
        """Return the global settings dict, creating it if needed."""
        # Create the global entry on first use.
        g = self._data.get(self._GLOBAL_KEY)
        if g is None:
            g = {}
            self._data[self._GLOBAL_KEY] = g
        return g

    async def get_sim_quota_defaults(self) -> List[Dict[str, Any]]:
        """Platform-wide Sim-Quota default templates (Setup → Simulations).
        Same schema as a tenant's ``central_sites_config.sim_quotas`` rows but
        site is optional (blank = "all sites"). A tenant's enabled sim_quotas
        override these per ``alert_type:alert_id:site``; the engine (Chunk 2)
        merges global defaults + tenant overrides."""
        # Copies of each valid default row.
        return [dict(d) for d in (self._global().get("sim_quota_defaults") or [])
                if isinstance(d, dict)]

    async def set_sim_quota_defaults(self, quotas: List[Dict[str, Any]]) -> None:
        """Replace the platform-wide Sim-Quota defaults and persist."""
        # Store copies of valid rows under the lock and save.
        async with self._lock:
            self._global()["sim_quota_defaults"] = [
                dict(d) for d in (quotas or []) if isinstance(d, dict)]
            await self._asave()

    # ── GLOBAL dongle-quarantine exclusion sims (Setup → Simulations → Defaults) ─
    # Platform-wide list of sim ids whose no-IP/no-SSID outcome is the POINT of the
    # sim (dhcp_fail, assoc_fail, …) and so must NOT trigger a dongle quarantine.
    # A T2 client running ONLY these sims past the grace window is left alone; one
    # running any non-excluded sim (or none) that never connects is shed. The spoke's
    # SimQuotaEngine reads the resolved value from its central_sites_config (the hub
    # pushes this global default down on every sim-quota push); a tenant csc
    # ``qt_exclude_sims`` overrides it per-tenant. Default = the locked decision set.
    async def get_qt_exclude_sims(self) -> List[str]:
        """Return the global list of sim ids that never trigger a dongle quarantine."""
        # Non-list values give an empty list; blank ids are dropped.
        v = self._global().get("qt_exclude_sims")
        if not isinstance(v, list):
            return []
        return [str(s) for s in v if str(s).strip()]

    async def set_qt_exclude_sims(self, sims: List[str]) -> None:
        """Replace the global quarantine-exclusion sim list and persist."""
        # Store trimmed, non-blank ids under the lock and save.
        async with self._lock:
            self._global()["qt_exclude_sims"] = [
                str(s).strip() for s in (sims or []) if str(s).strip()]
            await self._asave()

    # ── GLOBAL learned sim-quota operating points (Setup → Global Learned Values) ──
    # Platform-wide (superadmin-curated) published learned values, keyed per ALERT
    # ``{alert_type}:{alert_id}`` (no site): ``{op, floor, source_tenant,
    # published_at}``. A Global Admin pulls a learning tenant's stable learned_op
    # and publishes it here; other tenants' learning-OFF consumer rows seed/lift
    # from it via apply_adaptive_targets (applied_op = max(own, global)). Lives
    # under ``__global__`` so it's shared by every tenant.
    async def get_global_learned_values(self) -> Dict[str, Any]:
        """Return a copy of the published global learned values, keyed per alert."""
        # Copy; non-dicts give an empty dict.
        v = self._global().get("global_learned_values")
        return dict(v) if isinstance(v, dict) else {}

    async def set_global_learned_values(self, mapping: Dict[str, Any]) -> None:
        """Replace the published global learned values and persist them.

        A queued proposal that approving would now add nothing to (see
        _drop_published) is removed in the same save.
        """
        # Store a copy under the lock, drop the proposals it settles, and save.
        async with self._lock:
            published = dict(mapping) if isinstance(mapping, dict) else {}
            self._global()["global_learned_values"] = published
            pending = await self.get_global_learned_pending()
            _drop_published(pending, published)
            self._global()["global_learned_pending"] = pending
            await self._asave()

    # ── GLOBAL learned-value APPROVAL QUEUE (pending → admin approves → global) ──
    # When a learning tenant records a known-good, a copy is PROPOSED here keyed
    # per ALERT: ``{count, floor, knobs, time_to_stable_s, source_tenant,
    # proposed_at}``. A Global Admin reviews and approves → the entry is written
    # into ``global_learned_values`` (above), from which every tenant seeds. Lives
    # under ``__global__``. Auto-proposing here (not straight into
    # global_learned_values) is the "admin must approve before it goes to every
    # tenant" gate the operator asked for.
    # The controller proposes while an admin approves or rejects, so each edit is
    # one step under the lock on the current queue. A caller that read the queue,
    # awaited, and wrote its copy back would undo the other side's edit.
    async def get_global_learned_pending(self) -> Dict[str, Any]:
        """Return a copy of the learned values awaiting admin approval, keyed per alert."""
        # Copy; non-dicts give an empty dict.
        v = self._global().get("global_learned_pending")
        return dict(v) if isinstance(v, dict) else {}

    async def propose_global_learned(self, proposals: Dict[str, Any]) -> None:
        """Add or replace proposals in the approval queue and persist them.

        Each alert's queue entry is its newest proposal, except that one with
        no floor doesn't replace a queued one of the same count that has a
        floor: it would only lose the floor. A proposal that approving would
        add nothing to (its count is the published op, and it has no floor or
        the published one; see _drop_published) removes that alert's queued
        entry instead. Any other queued entry like that is removed too: the
        old approve path published a proposal without saving its removal. The
        published values are read here, under the lock, not by the caller: an
        admin can approve the same count while the controller sweeps, and a copy
        read before that would let an identical proposal back into the queue.
        """
        # Put the proposals into the current queue under the lock, drop the ones
        # approving would add nothing to, and save when the queue changed.
        async with self._lock:
            published = await self.get_global_learned_values()
            before = await self.get_global_learned_pending()
            pending = dict(before)
            # Read rejection markers under the same lock as queue updates: a
            # recovery pass may carry a snapshot taken before the admin rejected it.
            rejected = self._global().get("global_learned_rejected") or {}
            for ak, p in proposals.items():
                if any(_same_count(p, count) for count in rejected.get(ak, [])):
                    continue
                q = pending.get(ak)
                if (p.get("floor") is None and isinstance(q, dict)
                        and q.get("floor") is not None and _same_count(p, q.get("count"))):
                    continue
                pending[ak] = p
            _drop_published(pending, published)
            if pending != before:
                self._global()["global_learned_pending"] = pending
                await self._asave()

    async def approve_global_learned(self, keys: List[str], now: float) -> List[str]:
        """Move the named proposals into the published values and persist both.

        A missing proposal, or one with no count, is skipped and stays queued.
        Returns the keys that were published.
        """
        async with self._lock:
            # Current copies of both registries.
            pending = await self.get_global_learned_pending()
            published = await self.get_global_learned_values()
            approved = []
            # Publish each valid proposal and take it off the queue.
            for ak in keys:
                p = pending.get(ak)
                if not isinstance(p, dict) or p.get("count") is None:
                    continue
                published[ak] = {
                    "op": int(p["count"]),
                    "floor": int(p["floor"]) if p.get("floor") is not None else None,
                    "knobs": dict(p.get("knobs") or {}),
                    "time_to_stable_s": p.get("time_to_stable_s"),
                    "source_tenant": str(p.get("source_tenant") or ""),
                    "published_at": now,
                }
                pending.pop(ak, None)
                approved.append(ak)
            # Save both registries together when anything moved.
            if approved:
                self._global()["global_learned_values"] = published
                self._global()["global_learned_pending"] = pending
                await self._asave()
            return approved

    async def reject_global_learned(self, key: str) -> bool:
        """Drop and remember an alert/count pair; True when it was queued."""
        # Save the rejection and removal together so stale recovery snapshots
        # cannot resurrect this pair, even after a restart.
        async with self._lock:
            pending = await self.get_global_learned_pending()
            proposal = pending.pop(key, None)
            if proposal is None:
                return False
            if isinstance(proposal, dict) and proposal.get("count") is not None:
                rejected = self._global().setdefault("global_learned_rejected", {})
                counts = rejected.setdefault(key, [])
                if not any(_same_count(proposal, count) for count in counts):
                    counts.append(proposal["count"])
            self._global()["global_learned_pending"] = pending
            await self._asave()
            return True

    # ── GLOBAL simulation sharing (stacking) + N/A hide (Setup → Simulations) ──
    # Platform-wide (all tenants) authoritative per-sim shareable/stackable map
    # and the UI-only N/A hide map. A non-shareable sim can NEVER be stacked by
    # any tenant's SimQuotaEngine. Lives under ``__global__`` and is pushed to
    # every tenant's spoke as CS_CONFIG_UPDATE.sim_shareable.
    async def get_sim_shareable_global(self) -> Dict[str, Any]:
        """Return a copy of the global per-sim shareable (stackable) map."""
        # Copy; non-dicts give an empty dict.
        v = self._global().get("sim_shareable")
        return dict(v) if isinstance(v, dict) else {}

    async def set_sim_shareable_global(self, mapping: Dict[str, Any]) -> None:
        """Replace the global shareable map and persist it."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._global()["sim_shareable"] = dict(mapping) if isinstance(mapping, dict) else {}
            await self._asave()

    async def get_sim_na_global(self) -> Dict[str, Any]:
        """Return a copy of the global per-sim N/A (hidden in the UI) map."""
        # Copy; non-dicts give an empty dict.
        v = self._global().get("sim_na")
        return dict(v) if isinstance(v, dict) else {}

    async def set_sim_na_global(self, mapping: Dict[str, Any]) -> None:
        """Replace the global N/A map and persist it."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._global()["sim_na"] = dict(mapping) if isinstance(mapping, dict) else {}
            await self._asave()

    # Sim-stacking globals (weighted multi-sim fill of the spare pool). Live under
    # ``__global__`` and pushed to every spoke as CS_CONFIG_UPDATE.{sim_weights,
    # stack_cap,stack_rotation_s}. sim_weights = {sim_id: breadth weight}; stack_cap
    # = max sims/client; stack_rotation_s = re-shuffle cadence. See SimQuotaEngine
    # ._reconcile_stacked.
    async def get_sim_weights_global(self) -> Dict[str, Any]:
        """Return a copy of the global per-sim stacking weights."""
        # Copy; non-dicts give an empty dict.
        v = self._global().get("sim_weights")
        return dict(v) if isinstance(v, dict) else {}

    async def set_sim_weights_global(self, mapping: Dict[str, Any]) -> None:
        """Replace the global stacking weights and persist them."""
        # Store a copy under the lock and save.
        async with self._lock:
            self._global()["sim_weights"] = dict(mapping) if isinstance(mapping, dict) else {}
            await self._asave()

    async def get_stack_cap_global(self) -> int:
        """Return the global max sims per client (default 3)."""
        # Invalid stored values fall back to 3.
        try:
            return int(self._global().get("stack_cap", 3))
        except (TypeError, ValueError):
            return 3

    async def set_stack_cap_global(self, n: Any) -> None:
        """Set the global max sims per client (at least 0, invalid means 3) and persist."""
        # Under the lock, store the clamped value and save.
        async with self._lock:
            try:
                self._global()["stack_cap"] = max(0, int(n))
            except (TypeError, ValueError):
                self._global()["stack_cap"] = 3
            await self._asave()

    async def get_stack_rotation_s_global(self) -> int:
        """Return the global stack re-shuffle interval in seconds (default 600)."""
        # Invalid stored values fall back to 600.
        try:
            return int(self._global().get("stack_rotation_s", 600))
        except (TypeError, ValueError):
            return 600

    async def set_stack_rotation_s_global(self, s: Any) -> None:
        """Set the stack re-shuffle interval (at least 30s, invalid means 600) and persist."""
        # Under the lock, store the clamped value and save.
        async with self._lock:
            try:
                self._global()["stack_rotation_s"] = max(30, int(s))
            except (TypeError, ValueError):
                self._global()["stack_rotation_s"] = 600
            await self._asave()

    async def get_harvest_cooldown_s_global(self) -> int:
        """Return the global harvest cooldown in seconds (default 14400 = 4 hours)."""
        # Invalid stored values fall back to 4 hours.
        try:
            return int(self._global().get("harvest_cooldown_s", 14400))
        except (TypeError, ValueError):
            return 14400

    async def set_harvest_cooldown_s_global(self, s: Any) -> None:
        """Set the global harvest cooldown (at least 0, invalid means 4 hours) and persist."""
        # Under the lock, store the clamped value and save.
        async with self._lock:
            try:
                self._global()["harvest_cooldown_s"] = max(0, int(s))
            except (TypeError, ValueError):
                self._global()["harvest_cooldown_s"] = 14400
            await self._asave()

    async def get_global_usb_vidpids(self) -> List[Dict[str, Any]]:
        """Platform-wide (superadmin-certified) USB device list —
        {vidpid, type, label} dicts (the cs-spoke re-filter shape)."""
        # Copies of each valid device dict.
        return [dict(d) for d in (self._global().get("usb_vidpids") or [])
                if isinstance(d, dict)]

    async def set_global_usb_vidpids(self, devices: List[Dict[str, Any]]) -> None:
        """Replace the global certified USB device list and persist it."""
        # Store copies of valid dicts under the lock and save.
        async with self._lock:
            g = self._global()
            g["usb_vidpids"] = [dict(d) for d in (devices or []) if isinstance(d, dict)]
            await self._asave()

    async def get_global_usb_ignored_vidpids(self) -> List[str]:
        """Platform-wide ignored USB VID:PIDs — bare lowercased vidpid strings."""
        # Stored entries (dicts or strings).
        raw = self._global().get("usb_ignored_vidpids") or []
        out: List[str] = []
        # Reduce each entry to a unique lowercased VID:PID string.
        for d in raw:
            vp = (d.get("vidpid") if isinstance(d, dict) else d)
            vp = str(vp or "").strip().lower()
            if vp and vp not in out:
                out.append(vp)
        return out

    async def set_global_usb_ignored_vidpids(self, vidpids: List[Any]) -> None:
        """Replace the global ignored USB VID:PID list and persist it."""
        # Store the normalised list under the lock and save.
        async with self._lock:
            g = self._global()
            g["usb_ignored_vidpids"] = self._bare_vidpid_list(vidpids)
            await self._asave()

    # ── Global PCI-passthrough tier VID:PIDs (superadmin, platform-wide) ──────
    # T1/T3 are PCI passthrough. These platform-wide lists are merged (union)
    # with each tenant's t1_pci_vidpids/t3_pci_vidpids and pushed to every
    # tenant's spoke → agent, exactly like the global USB certified/ignored
    # lists. Bare lowercased ``vid:pid`` strings.
    @staticmethod
    def _bare_vidpid_list(vidpids: List[Any]) -> List[str]:
        """Normalise dicts or strings into a unique list of lowercased VID:PID strings."""
        # Keep each non-empty VID:PID once, in order.
        out: List[str] = []
        for d in (vidpids or []):
            vp = (d.get("vidpid") if isinstance(d, dict) else d)
            vp = str(vp or "").strip().lower()
            if vp and vp not in out:
                out.append(vp)
        return out

    async def get_global_t1_pci_vidpids(self) -> List[str]:
        """Return the global T1 PCI VID:PID list."""
        # Normalised copy of the stored list.
        return self._bare_vidpid_list(self._global().get("t1_pci_vidpids"))

    async def set_global_t1_pci_vidpids(self, vidpids: List[Any]) -> None:
        """Replace the global T1 PCI VID:PID list and persist it."""
        # Store the normalised list under the lock and save.
        async with self._lock:
            self._global()["t1_pci_vidpids"] = self._bare_vidpid_list(vidpids)
            await self._asave()

    async def get_global_t3_pci_vidpids(self) -> List[str]:
        """Return the global T3 PCI VID:PID list."""
        # Normalised copy of the stored list.
        return self._bare_vidpid_list(self._global().get("t3_pci_vidpids"))

    async def set_global_t3_pci_vidpids(self, vidpids: List[Any]) -> None:
        """Replace the global T3 PCI VID:PID list and persist it."""
        # Store the normalised list under the lock and save.
        async with self._lock:
            self._global()["t3_pci_vidpids"] = self._bare_vidpid_list(vidpids)
            await self._asave()

    # ── staleness sweep last-run status (Setup → Sync, cluster-wide) ──────────
    # Result of the most recent NetBox staleness sweep (background loop or
    # on-demand "Sweep now"). Cluster-wide (not per-tenant), so it lives under
    # the reserved __global__ key. Shape: {status, scanned, decommissioned,
    # deleted, ip_freed, errors, message, per_tenant, last_sync_ts}.
    async def get_staleness_sweep_status(self) -> Dict[str, Any]:
        """Return the last cluster-wide staleness-sweep status (empty if never run)."""
        # Copy; missing status gives an empty dict.
        return dict(self._global().get("staleness_sweep", {}))

    async def set_staleness_sweep_status(self, status: Dict[str, Any]) -> None:
        """Replace the cluster-wide staleness-sweep status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            g = self._global()
            g["staleness_sweep"] = status or {}
            await self._asave()

    # ── repo sync last-run status (Setup → Sync) ───────────────────────────
    # Result of the most recent GitHub repo sync (background loop or on-demand
    # "Sync now"). Pulls the hub tree + provisioning_repos/* locally and fans
    # SPOKE_UPDATE out to every approved spoke. Cluster-wide, so under __global__.
    # Shape: {last_sync_ts, hub: {status,message}, provisioning_repos: [...],
    # message}.
    async def get_repo_sync_status(self) -> Dict[str, Any]:
        """Return the last GitHub repo-sync status (empty if never run)."""
        # Copy; missing status gives an empty dict.
        return dict(self._global().get("repo_sync", {}))

    async def set_repo_sync_status(self, status: Dict[str, Any]) -> None:
        """Replace the GitHub repo-sync status and persist."""
        # Replace under the lock and save.
        async with self._lock:
            g = self._global()
            g["repo_sync"] = status or {}
            await self._asave()