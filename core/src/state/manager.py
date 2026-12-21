"""LM Hub state store — ``StateManager``.

Persists the Hub's JSON state to disk and serves as the single source of truth
for system-level and tenant-level configuration. State lives under
``data_dir`` (``/var/lib/lm/state`` in production, ``~/.local/share/lm/state``
fallback in dev) so it is **not** overwritten by git-driven hub updates.

- ``system_state`` — global config, approved/known modules, module display
  names + metadata, per-agent config (display name + per-agent cs/usb config),
  users, and an ``active_sessions``/``active_tenant`` view.
- ``tenant_state`` — per-tenant user settings, quotas, and module mappings.

Loads on construction, saves on mutation + via a background ``persistence_loop``
(atomic write through ``_save_file``), and merges defaults on load so new
fields appear without a migration. Sensitive values are encrypted at rest via
``security.encryption.hub_encryption``. Audience: Hub developers; see
``docs/modules/core.md`` for the module-level overview.
"""

# Standard-library imports: JSON, filesystem, logging, async, locking, time
# and context managers.
import json
import os
import logging
import asyncio
import threading
import time
from contextlib import contextmanager
from typing import Dict, Any, List, Optional
# Encrypts state files at rest.
from security.encryption import hub_encryption

# Logging configured by the process entrypoint (hub main.py); see base_spoke.py.
logger = logging.getLogger("State")

class StateManager:
    """JSON-backed Hub state store — the single source of truth for config.

    See the module docstring. ``__init__`` resolves ``data_dir`` (production
    ``/var/lib/lm/state`` with a home-dir fallback for dev), builds the system
    and tenant state dicts with their default shape, and loads from disk.
    """

    def __init__(self, system_path="system.json", tenants_path="tenants.json"):
        # Use /var/lib/lm/state for production persistence to avoid being overwritten by git updates
        # Fallback to a local 'data' directory if /var/lib/lm is not writable (e.g. in dev environments)
        self.data_dir = "/var/lib/lm/state"
        # Create the production directory if missing.
        try:
            if not os.path.exists(self.data_dir):
                os.makedirs(self.data_dir, exist_ok=True)
            # 0700 — the state dir holds Fernet-encrypted secrets (hub root
            # secret, spoke keys, session store, system_state creds). Even
            # encrypted, the dir must not be world-traversable/readable.
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass
            # Test writability
            test_file = os.path.join(self.data_dir, ".write_test")
            with open(test_file, "w") as f:
                f.write("test")
            os.remove(test_file)
        # Not usable: fall back to a directory in the user's home.
        except Exception as e:
            logger.warning(f"Cannot use {self.data_dir} (Permission denied or error: {e}). Falling back to home directory state storage.")
            self.data_dir = os.path.expanduser("~/.local/share/lm/state")
            os.makedirs(self.data_dir, exist_ok=True)
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass

        # Full paths of the system and tenant state files.
        self.system_path = os.path.join(self.data_dir, system_path)
        self.tenants_path = os.path.join(self.data_dir, tenants_path)

        # Set by _load_file when a state file decrypted only via a FALLBACK
        # (previous/legacy) Fernet key; load_state re-saves to migrate it to the
        # current key so a rotated LM_FERNET_KEY can't strand it later.
        self._needs_rekey = False

        # Open batch_tenant_writes blocks; while above 0, update_tenant leaves
        # the tenant-cache refresh to the outermost block's end.
        self._tenant_batch_depth = 0

        # System-level state: Hardware, Global Config, Modules, Auth
        self.system_state: Dict[str, Any] = {
            "global_config": {},
            "resources": {},
            "approved_modules": {},
            "known_modules": [],
            "module_names": {},
            "module_metadata": {},  # { spoke_id: { "display_name": "...", "description": "..." } }
            "active_sessions": {},
            "active_tenant": "default",
            "users": {},
            # Named permission GROUPS (RBAC). Keyed by group_id. Each:
            #   { "name": str, "description": str,
            #     "permissions": { <right-key>: bool, ... },   # same keys as a
            #                                                   # user's permissions
            #     "ldap_group": str,   # optional DN/cn for phase-2 LDAP linkage
            #     "protected": bool, "updated_at": float }
            # A user's effective permissions = union of the permissions of every
            # group in user["groups"] OR'd with the user's own per-user
            # permissions overrides (resolve_effective_permissions in access.py).
            # _merge_defaults back-fills this on existing encrypted state with no
            # migration.
            "permission_groups": {},
            # Per-Proxmox-agent config (unified agent). Shape:
            #   { agent_id: { display_name: str,
            #                 client_simulation: { enabled: bool, tenant_id: str|None, usb_config: {} } } }
            # `display_name` is the new home for the rename value; `agent_display_names`
            # (below) is kept as a read fallback for one release during migration.
            "agent_config": {},
            # Per-spoke last-contacted unix epoch, persisted across hub reboots
            # so an approved spoke that WAS connected doesn't reset to "Never
            # connected / RED" the moment the hub restarts (in-memory
            # heartbeat.last_seen / spoke_telemetry are lost on reboot; this
            # survives in the Fernet-encrypted system.json). Seeded back into
            # hub.heartbeat.last_seen at startup. Written via _mark_dirty (the
            # 60s persistence_loop flushes) — NOT save_state — so a heartbeat
            # tick never costs a disk write. Stale entries are pruned when a
            # spoke is deleted (delete_module).
            "spoke_last_seen": {},
            # Decommissioned (retired) spokes + relayed node-agents — a SOFT
            # delete. The registration record + last-known summary are KEPT (so an
            # operator can see/restore a retired box), but the spoke is excluded
            # from the out-of-contact alert loop (run_spoke_alert_loop) so a
            # retired-but-offline box stops firing spoke_out_of_contact. The UI
            # badges it "Decommissioned" (grey) and offers Restore. A full wipe is
            # still DELETE /setup/spokes/{id} (remove_module). Spokes are keyed by
            # their primary key; relayed node-agents (pxmx) by agent_id (hub-side,
            # so cleanup works even when the parent spoke is offline).
            "decommissioned_spokes": [],
            "decommissioned_agents": [],
        }

        # Tenant-level state: User settings, Quotas, Mappings
        self.tenant_state: Dict[str, Any] = {
            "tenants": {}
        }

        # Replace the defaults with whatever is saved on disk.
        self.load_state()

        # Write coalescing: the persistence_loop is the backstop for in-memory
        # mutations that don't explicitly save_state() (update_global_config,
        # register_module, update_tenant, …). A dirty flag lets the loop skip
        # the encrypt+fsync+backup rewrite when nothing changed — previously it
        # rewrote both files every 60s unconditionally, forever, even when idle
        # (pure write amplification at scale). _dirty_lock guards the flag
        # (touched on every mutation); _write_lock serializes the file writes
        # across the api thread (explicit save_state) and the asyncio-loop
        # thread (persistence_loop), which could otherwise race on the shared
        # ``<path>.tmp`` and corrupt the atomic write.
        self._dirty: bool = False
        self._dirty_lock = threading.Lock()
        self._write_lock = threading.Lock()

    def _mark_dirty(self) -> None:
        """Flag that in-memory state changed and needs persisting.

        Set by the in-memory mutators (update_global_config, register_module,
        update_module_metadata, update_tenant, set_active_tenant,
        map_tenant_resource). The persistence_loop flushes it within one
        interval; an explicit save_state() flushes immediately and clears it.
        """
        with self._dirty_lock:
            self._dirty = True

    def _load_file(self, path: str) -> Optional[Dict]:
        """Helper to load and decrypt a state file, falling back to plain text."""
        # A missing file means no saved state.
        if not os.path.exists(path):
            return None
        # Read the raw bytes; an empty file also means no state.
        try:
            with open(path, "rb") as f:
                content = f.read()
                if not content:
                    from security.hsm import HSMError, enabled
                    if enabled():
                        raise HSMError("Existing HSM state file is empty")
                    return None
                try:
                    # Try decrypting (current key → previous rotation keys →
                    # legacy). If a FALLBACK key succeeded, flag a re-key so
                    # load_state re-encrypts under the current key — otherwise a
                    # rotated LM_FERNET_KEY leaves system.json/tenants.json
                    # readable only by the old key, and a later rotation strands
                    # them (the incident this guards against).
                    decrypted, used_primary = hub_encryption.decrypt_with_meta(content)
                    if not used_primary:
                        self._needs_rekey = True
                        logger.warning("State file %s decrypted with a FALLBACK key "
                                       "(previous/legacy); will re-encrypt under the "
                                       "current key on next save.", path)
                    return json.loads(decrypted)
                except Exception as e:
                    # Fail-closed when the operator set LM_ALLOW_PLAINTEXT_FALLBACK=0:
                    # a botched rotation / lost key must NOT silently flip a state
                    # file to a plaintext read. KeyManager gates keys.json the same
                    # way; the gate must hold across every encrypted store.
                    from security.encryption import plaintext_fallback_allowed
                    if not plaintext_fallback_allowed():
                        logger.error(
                            f"Decryption failed for {path} and "
                            f"LM_ALLOW_PLAINTEXT_FALLBACK=0 — refusing plaintext "
                            f"fallback (re-run rotate_fernet_key to re-encrypt).")
                        from security.hsm import HSMError, enabled
                        if enabled():
                            raise HSMError("Existing HSM state could not be decrypted")
                        return None
                    logger.warning(f"Decryption failed for {path}, trying plain text: {e}")
                    # Fallback to plain text for migration (re-read as text)
                    with open(path, "r") as pf:
                        return json.load(pf)
        # Any other read error is logged and treated as no state.
        except Exception as e:
            logger.error(f"Critical error reading state file {path}: {e}")
            from security.hsm import HSMError, enabled
            if enabled():
                raise HSMError("Cannot load existing encrypted hub state in HSM mode") from None
            return None

    def _save_file(self, path: str, data: Dict):
        """Helper to save state file atomically with encryption and backup.
        Synchronous path (serialize + write together) for the immediate
        save_state() callers that want durability before returning."""
        # Serialise and hand off to the encrypted writer.
        self._write_encrypted(path, json.dumps(data, indent=2, default=str))

    def _write_encrypted(self, path: str, json_data: str):
        """Encrypt a PRE-SERIALIZED JSON string and atomically write it (+backup).

        Split from _save_file so the periodic flush can serialize on the event
        loop (atomic — json.dumps can't yield) and offload just THIS part — the
        multi-second encrypt + fsync + backup at scale — to a worker thread.
        Operates only on an immutable string, so it is thread-safe."""
        # Temporary and backup file paths.
        tmp_path = path + ".tmp"
        bak_path = path + ".bak"
        try:
            encrypted_data = hub_encryption.encrypt(json_data)

            # 1. Write to temporary file
            with open(tmp_path, "wb") as f:
                f.write(encrypted_data)
                f.flush()
                os.fsync(f.fileno())
            # 0600 — encrypted state files must not be world-readable (item-11
            # hardening goal; content is Fernet-encrypted but the mode matters).
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass

            # 2. Create backup of existing file if it exists
            if os.path.exists(path):
                import shutil
                shutil.copy2(path, bak_path)
                try:
                    os.chmod(bak_path, 0o600)
                except OSError:
                    pass

            # 3. Atomic replace (the chmod'd tmp inode becomes the final path)
            os.replace(tmp_path, path)
        # On failure, log, remove the temp file and re-raise.
        except Exception as e:
            logger.error(f"Failed to atomically save state to {path}: {e}")
            # Clean up tmp file if it exists
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            raise

    def _merge_defaults(self, loaded: Dict, defaults: Dict) -> Dict:
        """Merge loaded state with defaults to ensure all keys exist."""
        # Add missing keys; for dicts also add missing sub-keys.
        for key, default_val in defaults.items():
            if key not in loaded:
                loaded[key] = default_val
            elif isinstance(default_val, dict) and isinstance(loaded[key], dict):
                # Recursively merge dicts one level deep
                for sub_key, sub_default in default_val.items():
                    if sub_key not in loaded[key]:
                        loaded[key][sub_key] = sub_default
        return loaded

    def load_state(self):
        """Loads state from dual JSON disk caches with backup recovery."""
        # Load System State
        # Fall back to the .bak copy if the main file is unusable.
        sys_state = self._load_file(self.system_path)
        if sys_state is None and os.path.exists(self.system_path + ".bak"):
            logger.warning(f"System state {self.system_path} corrupted or missing, trying backup...")
            sys_state = self._load_file(self.system_path + ".bak")

        if sys_state:
            # Migration: move global_config["opn"] to global_config["firewalls"]
            global_config = sys_state.get("global_config", {})
            if "opn" in global_config and "firewalls" not in global_config:
                opn_cfg = global_config.pop("opn")
                if isinstance(opn_cfg, dict):
                    import uuid
                    firewall_id = str(uuid.uuid4())
                    firewall_entry = {
                        "id": firewall_id,
                        "name": "Default OPNsense Firewall",
                        "model": "opnsense",
                        **opn_cfg
                    }
                    global_config["firewalls"] = [firewall_entry]
                    sys_state["global_config"] = global_config
                    logger.info(f"Migrated OPNsense singleton config to multi-firewall list (ID: {firewall_id})")

            # Merge with defaults to ensure all keys exist (handles old state files)
            sys_defaults = {
                "global_config": {},
                "resources": {},
                "approved_modules": {},
                "known_modules": [],
                "module_names": {},
                "module_metadata": {},
                "active_sessions": {},
                "active_tenant": "default",
                "users": {},
                "agent_config": {},
                "spoke_last_seen": {},
                "permission_groups": {},
                "decommissioned_spokes": [],
                "decommissioned_agents": []
            }
            sys_state = self._merge_defaults(sys_state, sys_defaults)
            self.system_state = sys_state
            logger.info(f"System state loaded successfully from {self.system_path}")
        else:
            logger.info("No valid system state found, using defaults.")

        # Load Tenant State
        # Fall back to the .bak copy if the main file is unusable.
        ten_state = self._load_file(self.tenants_path)
        if ten_state is None and os.path.exists(self.tenants_path + ".bak"):
            logger.warning(f"Tenant state {self.tenants_path} corrupted or missing, trying backup...")
            ten_state = self._load_file(self.tenants_path + ".bak")

        if ten_state:
            # Merge with defaults
            ten_defaults = {"tenants": {}}
            ten_state = self._merge_defaults(ten_state, ten_defaults)
            self.tenant_state = ten_state
            logger.info(f"Tenant state loaded successfully from {self.tenants_path}")
        else:
            logger.info("No valid tenant state found, using defaults.")
        # Rebuild access's tenant caches (shared tenant, groups, twins) from the
        # records just loaded. Lazy import: access is a leaf module, state stays
        # importable alone.
        from access import refresh_tenant_caches
        refresh_tenant_caches(self.tenant_state)

        # A state file decrypted via a fallback (previous/legacy) key — re-save
        # NOW to re-encrypt everything under the current key so the old key can
        # be retired safely and a future rotation can't strand these files.
        if self._needs_rekey:
            logger.warning("Re-encrypting state under the current key (fallback-key "
                           "load detected) …")
            # Write both files under the write lock, then clear the dirty flag.
            try:
                self.save_state()
            except Exception as e:  # noqa: BLE001
                logger.error("Re-key save failed: %s", e)
            self._needs_rekey = False

    def save_state(self):
        """Saves memory state to dual JSON disk caches with atomic writes.

        Synchronous + immediate: callers (request handlers, key rotation, the
        update pipeline) get durability before they return. Clears the dirty
        flag so the persistence_loop doesn't redundantly rewrite the same
        state on its next tick. The _write_lock serializes this against a
        concurrent loop flush.
        """
        try:
            with self._write_lock:
                self._save_file(self.system_path, self.system_state)
                self._save_file(self.tenants_path, self.tenant_state)
            with self._dirty_lock:
                self._dirty = False
            # DEBUG, not INFO: this fires on every save_state() call (request
            # handlers, key rotation, the update pipeline), which made it ~96%
            # of all hub log lines and buried real events. A successful,
            # routine persist is not news — failures still log at ERROR below,
            # and Debug Mode re-reveals this line when tracing persistence.
            logger.debug("State persisted to disk (system & tenants) atomically")
        except Exception as e:
            logger.error(f"Failed to save state to disk: {e}")
            raise

    async def save_state_now(self):
        """Immediate durable persist, offloaded to a thread (async callers).

        RULE — which persist to use from a request handler / async task:
        - ``_mark_dirty()`` (via a mutator, or directly): the default. The 60s
          persistence_loop flushes it; a crash may lose up to one interval of
          in-memory-only changes. Use for config toggles, cache stamps,
          telemetry, display names — anything trivially re-doable.
        - ``await save_state_now()``: durability-critical writes where a 60s
          loss window is unacceptable — secrets/PSKs/tokens just issued or
          rotated, onboarding/approval records the counterparty now depends
          on, key rotation. Same durability as save_state() but the
          encrypt+fsync+backup runs in a worker thread so the event loop
          (heartbeats, WS traffic) never stalls behind it.
        - sync ``save_state()``: shutdown paths and synchronous (non-async)
          contexts only.
        """
        await asyncio.to_thread(self.save_state)

    async def persistence_loop(self, interval=60):
        """Background task that persists state to disk — but only when dirty.

        Previously this rewrote both encrypted state files every ``interval``
        unconditionally, which at scale (hundreds of tenants, large tenants.json)
        meant an encrypt+fsync+backup-copy every 60s forever, even when nothing
        had changed. Now it flushes only when a mutation marked the state dirty,
        via ``_flush_if_dirty`` (extracted so the dirty-flag mechanics are unit
        testable without sleeping a full interval). ``interval`` is also the
        max staleness bound for an in-memory-only mutation (the crash-recovery
        safety net).
        """
        # Sleep, then flush if anything changed.
        while True:
            await asyncio.sleep(interval)
            await self._flush_if_dirty()

    async def _flush_if_dirty(self) -> bool:
        """Persist state if dirty; return True if a write happened.

        Clear-before-write: the flag is dropped *before* the write so a mutation
        during the write re-marks dirty and is picked up on the next tick (no
        loss). On write failure the flag is restored so the next tick retries.
        """
        # Nothing to do unless dirty; clear the flag before writing.
        with self._dirty_lock:
            if not self._dirty:
                return False
            self._dirty = False
        try:
            # Serialize ON the event loop — json.dumps holds the GIL and never
            # awaits, so it is ATOMIC w.r.t. the single-threaded loop (no
            # "dict changed size during iteration" from a concurrent heartbeat
            # mutating spoke_last_seen). Then OFFLOAD the encrypt + fsync + backup
            # — the multi-second, I/O-heavy part at scale (100s of spokes) — to a
            # thread, so the 60s flush can no longer stall the loop and flip real
            # modules offline until it finishes. _write_lock serializes this
            # against a concurrent synchronous save_state().
            sys_json = json.dumps(self.system_state, indent=2, default=str)
            ten_json = json.dumps(self.tenant_state, indent=2, default=str)
            await asyncio.to_thread(self._write_both_locked, sys_json, ten_json)
            # DEBUG for the same reason as save_state's line: a routine 60s
            # flush succeeding is not news. Errors below still log at ERROR.
            logger.debug("State persisted to disk (dirty-flagged flush, offloaded)")
            return True
        # On failure, log and re-mark dirty so the next tick retries.
        except Exception as e:
            logger.error(f"Persistence loop error: {e}")
            with self._dirty_lock:
                self._dirty = True  # retry next tick
            return False

    def _write_both_locked(self, sys_json: str, ten_json: str):
        """Encrypt + write both state files under the write lock. Runs in a
        worker thread (via asyncio.to_thread) on pre-serialized strings."""
        with self._write_lock:
            self._write_encrypted(self.system_path, sys_json)
            self._write_encrypted(self.tenants_path, ten_json)

    # --- System Management ---

    def get_global_config(self) -> Dict:
        """Return the global config dict (update sources, global branch, etc.)."""
        return self.system_state.get("global_config", {})

    def update_global_config(self, config: Dict):
        """Merge ``config`` into the global config (caller is responsible for saving)."""
        # Merge in the changes and mark state for saving.
        gc = self.system_state.setdefault("global_config", {})
        gc.update(config)
        self._mark_dirty()

    def register_module(self, module_id: str, approved: bool = False, display_name: str = None):
        """Record a module as known, set its approval flag, and seed its metadata."""
        # Add to the known list and record the approval flag.
        known_modules = self.system_state.setdefault("known_modules", [])
        if module_id not in known_modules:
            known_modules.append(module_id)

        self.system_state.setdefault("approved_modules", {})[module_id] = approved

        # Initialize metadata
        module_metadata = self.system_state.setdefault("module_metadata", {})
        if module_id not in module_metadata:
            module_metadata[module_id] = {
                "display_name": display_name or module_id,
                "description": ""
            }

        if display_name:
            module_metadata[module_id]["display_name"] = display_name

        # Sync with legacy module_names for compatibility
        self.system_state.setdefault("module_names", {})[module_id] = module_metadata[module_id]["display_name"]
        self._mark_dirty()

    def remove_module(self, module_id: str, save: bool = True):
        """Symmetric counterpart to register_module: drop a spoke/agent and all
        of its persisted metadata. Used by the "Delete" action in Setup → Spokes
        & Agents to remove a dead/unwanted registration entirely."""
        # Remove the module from every module-keyed store.
        known = self.system_state.get("known_modules", [])
        if module_id in known:
            known.remove(module_id)
        self.system_state.get("approved_modules", {}).pop(module_id, None)
        self.system_state.get("module_names", {}).pop(module_id, None)
        self.system_state.get("module_metadata", {}).pop(module_id, None)
        # Proxmox node-agent display-name overrides live here; harmless if absent.
        self.system_state.get("agent_display_names", {}).pop(module_id, None)
        # A full delete also clears any decommission marker (moot — the record
        # is gone — but keeps the list from accreting dead ids).
        ds = self.system_state.get("decommissioned_spokes", [])
        if module_id in ds:
            ds.remove(module_id)
        # An event-loop caller passes save=False and lets the deferred writer persist.
        if save:
            self.save_state()
        else:
            self._mark_dirty()

    # ── Decommission (soft retire) ─────────────────────────────────────────
    # See the system_state["decommissioned_*"] comment for semantics. Spokes +
    # generic Hub-direct agents are module-type "agent" spokes → keyed by their
    # primary key (decommissioned_spokes). Relayed Proxmox node-agents connect
    # through a parent spoke → keyed by agent_id (decommissioned_agents), so a
    # stale agent can be retired even while its parent spoke is offline.
    def decommission_module(self, module_id: str) -> bool:
        """Soft-retire a spoke/generic-agent: keep its record, but exclude it
        from the out-of-contact alert loop. Returns True if the flag changed."""
        # Add to the decommissioned list (once) and save.
        lst = self.system_state.setdefault("decommissioned_spokes", [])
        if module_id in lst:
            return False
        lst.append(module_id)
        self.save_state()
        return True

    def restore_module(self, module_id: str) -> bool:
        """Un-decommission a spoke/generic-agent (re-enables out-of-contact
        alerting). Returns True if it was decommissioned."""
        # Remove from the decommissioned list and save.
        lst = self.system_state.get("decommissioned_spokes", [])
        if module_id not in lst:
            return False
        lst.remove(module_id)
        self.save_state()
        return True

    def is_module_decommissioned(self, module_id: str) -> bool:
        """True if the spoke/generic agent is decommissioned."""
        return module_id in self.system_state.get("decommissioned_spokes", [])

    def decommission_agent(self, agent_id: str) -> bool:
        """Soft-retire a relayed node-agent. Returns True if the flag changed."""
        # Add to the decommissioned-agents list (once) and save.
        lst = self.system_state.setdefault("decommissioned_agents", [])
        if agent_id in lst:
            return False
        lst.append(agent_id)
        self.save_state()
        return True

    def restore_agent(self, agent_id: str) -> bool:
        """Un-decommission a relayed node-agent. Returns True if it was decommissioned."""
        # Remove from the decommissioned-agents list and save.
        lst = self.system_state.get("decommissioned_agents", [])
        if agent_id not in lst:
            return False
        lst.remove(agent_id)
        self.save_state()
        return True

    def is_agent_decommissioned(self, agent_id: str) -> bool:
        """True if the relayed node-agent is decommissioned."""
        return agent_id in self.system_state.get("decommissioned_agents", [])

    def update_module_metadata(self, module_id: str, metadata: Dict[str, Any]):
        """Updates the display name and description for a spoke."""
        # Create the metadata record if needed, then apply the changes.
        module_metadata = self.system_state.setdefault("module_metadata", {})
        if module_id not in module_metadata:
            module_metadata[module_id] = {"display_name": module_id, "description": ""}

        module_metadata[module_id].update(metadata)

        # Sync with legacy module_names
        if "display_name" in metadata:
            self.system_state.setdefault("module_names", {})[module_id] = metadata["display_name"]
        self._mark_dirty()

    def rename_module(self, old_id: str, new_id: str) -> None:
        """Re-key a spoke/agent's persisted state from ``old_id`` → ``new_id``.

        Used when a cloned+renamed spoke reconnects with the same install UUID but
        a new id (derived from its new hostname): we carry over its approval,
        tenant binding, display name, and install UUID/hostname so it does NOT
        need re-approval. Moves every module-keyed store. ``agent_config`` (keyed
        by agent_id) is handled separately by :meth:`rename_agent`. Idempotent if
        ``old_id == new_id`` or ``old_id`` is unknown.
        """
        # Nothing to do when the id is unchanged.
        if old_id == new_id:
            return
        # Move each module-keyed entry from the old id to the new one.
        ss = self.system_state
        am = ss.get("approved_modules", {})
        if old_id in am:
            am[new_id] = am.pop(old_id)
        km = ss.get("known_modules", [])
        if old_id in km:
            km[km.index(old_id)] = new_id
        mn = ss.get("module_names", {})
        if old_id in mn:
            mn[new_id] = mn.pop(old_id)
        mm = ss.get("module_metadata", {})
        if old_id in mm:
            mm[new_id] = mm.pop(old_id)
        # Legacy per-agent display-name override (read fallback during migration).
        adn = ss.get("agent_display_names", {})
        if old_id in adn:
            adn[new_id] = adn.pop(old_id)
        self._mark_dirty()

    def rename_agent(self, old_id: str, new_id: str) -> None:
        """Re-key an agent's per-agent config (``agent_config``) ``old_id`` → ``new_id``.

        Called when a cloned+renamed Proxmox node reconnects with the same agent
        install UUID but a new agent id, so its client-simulation/tenant config
        carries over instead of being lost. Idempotent.
        """
        # Nothing to do when the id is unchanged.
        if old_id == new_id:
            return
        # Move the agent's config to the new id.
        ac = self.system_state.get("agent_config", {})
        if old_id in ac:
            ac[new_id] = ac.pop(old_id)
            self._mark_dirty()

    def set_module_name(self, module_id: str, name: str):
        """Set an operator-owned display name, even if it matches the hostname."""
        self.update_module_metadata(
            module_id, {"display_name": name, "display_name_source": "operator"})

    def get_module_name(self, module_id: str) -> str:
        """Return a module's display name, defaulting to its id."""
        return self.system_state.get("module_metadata", {}).get(module_id, {}).get("display_name", module_id)

    def set_spoke_tenant(self, module_id: str, tenant_id: str):
        """Bind a spoke to a tenant (admin assigns at approval time). Stored in
        module_metadata so it persists with the rest of system_state."""
        self.update_module_metadata(module_id, {"tenant_id": tenant_id})

    def get_spoke_tenant(self, module_id: str) -> Optional[str]:
        """Return the tenant a spoke is bound to, or None."""
        return self.system_state.get("module_metadata", {}).get(module_id, {}).get("tenant_id")

    def get_approved_modules(self) -> Dict[str, bool]:
        """Return the ``{module_id: approved}`` map for all registered modules."""
        return self.system_state.get("approved_modules", {})

    # --- Spoke last-seen (persisted across hub reboots) ---

    def get_spoke_last_seen(self) -> Dict[str, float]:
        """Return the persisted ``{spoke_id: unix_epoch}`` map.

        Source of truth for ``hub.heartbeat.last_seen`` re-seeding at startup:
        the in-memory heartbeat dict is wiped on a hub reboot, which made every
        approved spoke flip to RED / "Never connected" even though it was
        connected seconds before the restart. This dict lives in the
        Fernet-encrypted ``system.json`` so it survives.
        """
        return self.system_state.get("spoke_last_seen", {}) or {}

    def set_spoke_last_seen(self, spoke_id: str, ts: float) -> None:
        """Record ``spoke_id``'s last-contacted epoch.

        Marks the state dirty so the 60s persistence_loop flushes it — does NOT
        call save_state(), so a heartbeat tick (the hot-path caller) never
        triggers an encrypt+fsync+backup disk write. Best-effort: a crash
        within the 60s window loses at most one minute of last_seen granularity,
        which is fine for the 15-min staleness threshold the UI uses.
        """
        # Ignore empty ids and non-numeric timestamps.
        if not spoke_id:
            return
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            return
        # Only mark dirty when the value actually changed.
        ls = self.system_state.setdefault("spoke_last_seen", {})
        if ls.get(spoke_id) != ts:
            ls[spoke_id] = ts
            self._mark_dirty()

    def clear_spoke_last_seen(self, spoke_id: str) -> None:
        """Drop a spoke's persisted last-seen (on delete/recreate)."""
        if not spoke_id:
            return
        # Remove the entry if present.
        ls = self.system_state.get("spoke_last_seen", {}) or {}
        if spoke_id in ls:
            ls.pop(spoke_id, None)
            self._mark_dirty()

    # --- Tenant Management ---

    def get_tenant(self, tenant_id: str) -> Optional[Dict]:
        """Return a tenant record by id (exact match first, then ignoring
        surrounding spaces), or None. Case is not folded; tenant_key finds the
        stored spelling of an id given in another case."""
        # Standardize the input ID: remove whitespace and treat as string
        clean_id = str(tenant_id).strip()

        tenants = self.tenant_state.get("tenants", {})

        # Try exact match first: the id as given (so a legacy " ACME " finds
        # its own record, not a stored "ACME"), then without surrounding spaces.
        if str(tenant_id) in tenants:
            return tenants[str(tenant_id)]
        tenant = tenants.get(clean_id)
        if tenant:
            return tenant

        # Try converting to int if the input looks like a number
        try:
            int_id = int(clean_id)
            tenant = tenants.get(int_id)
            if tenant:
                return tenant
        except (ValueError, TypeError):
            pass

        # Final fallback: scan all keys and strip them to find a match
        for key in tenants.keys():
            if str(key).strip() == clean_id:
                return tenants[key]

        # Tenant miss: log at DEBUG (not INFO) and never dump the full tenant-id
        # list. A miss can fire on every frame for a misconfigured spoke/tenant,
        # and INFO-listing every tenant id on each miss floods the hub log and
        # leaks the full tenant roster. Keep the miss detectable at DEBUG with
        # the requested id + a tenant count so operators can still confirm a
        # lookup happened without grepping a noisy INFO stream.
        logger.debug(
            f"StateManager: get_tenant miss for id='{tenant_id}' "
            f"(cleaned: '{clean_id}'); tenant_count={len(tenants)}"
        )
        return None

    def tenant_key(self, tenant_id) -> Optional[str]:
        """The key of the tenant ``tenant_id`` names, or None if none does.

        The exact spelling wins. Otherwise the one stored id, or the built-in
        Admin tenant ("default", access.ADMIN_TENANT_ID, which exists before
        any record is stored for it), that is equal to it ignoring case and
        surrounding spaces, as the access checks compare ids
        (access.match_tenant_id). Raises ValueError when several match that
        way (tenants saved before update_tenant kept ids unique, such as
        "ACME" beside " ACME ", or a "Default" record beside the built-in
        "default"), or when one does and so does a deleted twin's id
        (access.retired_twin_ids), rather than guessing which tenant is meant.
        A blank id names no tenant."""
        # Lazy import: access is a leaf module, state stays importable alone.
        from access import match_tenant_id, retired_twin_ids
        stored = self.tenant_state.get("tenants", {}) or {}
        return match_tenant_id(tenant_id, set(map(str, stored)) | {"default"},
                               retired_twin_ids(self.tenant_state))

    def update_tenant(self, tenant_id: str, data: Dict):
        """Merge ``data`` into a tenant's record, creating the tenant if new.

        An id that differs from a stored one only by case or surrounding spaces
        names that tenant (tenant_key), so the data merges into it: a second
        record would be a tenant the access checks cannot tell apart from the
        first (a member of "acme" would pass the gates for "ACME"). Raises
        ValueError when tenant_key cannot name one tenant, and for a new
        blank id, which names no tenant (as a scope it would read as no
        selection). A blank-id record saved before that stays editable by its
        exact id, so a single-shared sweep can still clear its flag.

        Every write refreshes access's tenant caches (refresh_tenant_caches),
        so a new twin is told apart from its sibling at once, whichever route
        or loop wrote it. Inside batch_tenant_writes, the block refreshes them
        once at its end instead."""
        tenants = self.tenant_state.setdefault("tenants", {})
        if tenant_id not in tenants and (tenant_id is None or not str(tenant_id).strip()):
            raise ValueError("tenant id is blank")
        # Merge into the stored tenant this id names, or create it.
        key = self.tenant_key(tenant_id)
        if key is None:
            from console_dpa_guard import check_tenant_creation
            check_tenant_creation(self, tenant_id)
        tenants.setdefault(tenant_id if key is None else key, {}).update(data)
        self._mark_dirty()
        # Refresh the caches now, unless a batch refreshes them at its end.
        if not self._tenant_batch_depth:
            # Lazy import: access is a leaf module, state stays importable alone.
            from access import refresh_tenant_caches
            refresh_tenant_caches(self.tenant_state)

    @contextmanager
    def batch_tenant_writes(self):
        """Refresh access's tenant caches once for every update_tenant in the
        block, at its end, instead of once per call.

        A loop that writes every tenant (the 5-minute NetBox tenant and
        tenant-group sync, POST /setup/sync-tenants, the test feed's tenant
        shells) otherwise rebuilds the caches once per tenant, about 1.1 s a
        cycle at 500 tenants. Until the block ends, the caches miss its
        writes, so the block must not await: with no await, no other request
        runs in between to read them. The refresh runs even when the block
        raises, so a write made before the error still reaches the caches.
        Blocks may nest; only the outermost one refreshes."""
        self._tenant_batch_depth += 1
        try:
            yield
        finally:
            self._tenant_batch_depth -= 1
            # Leaving the outermost block: one refresh covers all its writes.
            if not self._tenant_batch_depth:
                # Lazy import: access is a leaf module, state stays importable alone.
                from access import refresh_tenant_caches
                refresh_tenant_caches(self.tenant_state)

    def delete_tenant(self, tenant_id: str) -> Optional[List[str]]:
        """Remove a tenant's registry record and detach it from every user and
        permission group.

        Returns the ids of the users who lost a grant of it, so the caller can
        end their sessions and API tokens: each holds a snapshot of the user's
        tenants, and a stale grant would still reach the deleted tenant's
        per-module records, which stay tagged with its id. Returns None when
        no tenant matched.

        When a twin that differs from it only by case or surrounding spaces is
        still stored (or is the built-in "default"), the deleted id is kept in
        ``tenant_state["retired_twin_ids"]`` (access.retired_twin_ids), so the
        access checks keep telling it apart from the survivor: its records
        never come to name the survivor, and no other spelling of the two
        names either (tenant_key).

        A user's saved default tenant (the one the WebUI opens on) that named
        it is cleared too. Does NOT touch per-module data (NetBox objects,
        simulations, etc.) or spoke bindings — the caller is expected to guard
        against deleting a tenant that still owns spokes. If the deleted
        tenant was the active one, the active pointer falls back to
        ``default``.
        """
        # Find the tenant key: the exact spelling first, then one that differs
        # only by surrounding spaces (mirroring get_tenant), so deleting a
        # legacy " ACME " never removes a stored "ACME" instead.
        tenants = self.tenant_state.setdefault("tenants", {})
        clean_id = str(tenant_id).strip()
        match = None
        if str(tenant_id) in tenants:
            match = str(tenant_id)
        elif clean_id in tenants:
            match = clean_id
        else:
            for key in list(tenants.keys()):
                if str(key).strip() == clean_id:
                    match = key
                    break
        # Unknown tenant: nothing removed.
        if match is None:
            return None
        tenants.pop(match, None)
        # Lazy import: access is a leaf module, state stays importable alone.
        from access import goes_with_deleted_tenant, refresh_tenant_caches, retired_twin_ids
        remaining = set(map(str, tenants)) | {"default"}
        # Keep the id as retired while a twin of it survives; see the docstring.
        folded = str(match).strip().casefold()
        retired = retired_twin_ids(self.tenant_state)
        if folded and str(match) not in retired and any(
                t != match and t.strip().casefold() == folded for t in remaining):
            self.tenant_state["retired_twin_ids"] = retired + [str(match)]
        # Detach the tenant from every user's assignment list so stale grants
        # don't dangle after the tenant is gone. Another spelling of the id is
        # the same grant (the access checks match ids in any case), so it goes
        # too; otherwise it would grant a later tenant re-created under the id.
        # The exact id of a remaining twin stays (goes_with_deleted_tenant).

        def _goes(t):
            """Whether ``t`` named the deleted tenant."""
            return goes_with_deleted_tenant(t, match, remaining)
        # Detach it from every permission group: an Entra login copies its
        # groups' tenants onto the user record (groups_and_tenants_for_membership).
        for grp in (self.system_state.get("permission_groups", {}) or {}).values():
            gts = grp.get("tenants") if isinstance(grp, dict) else None
            if isinstance(gts, list) and any(_goes(t) for t in gts):
                grp["tenants"] = [t for t in gts if not _goes(t)]
        # Detach it from each user, noting whose grants changed, and clear a
        # saved default tenant that named it, so it never opens a twin.
        detached = []
        for uid, user_data in (self.system_state.get("users", {}) or {}).items():
            uts = user_data.get("tenants")
            if isinstance(uts, list) and any(_goes(t) for t in uts):
                user_data["tenants"] = [t for t in uts if not _goes(t)]
                detached.append(uid)
            if _goes(user_data.get("default_tenant")):
                user_data.pop("default_tenant", None)
        # If the deleted tenant was active, fall back to the default view.
        if _goes(self.system_state.get("active_tenant")):
            self.system_state["active_tenant"] = "default"
        self._mark_dirty()
        # Refresh access's tenant caches: a deleted shared tenant stops being
        # shared, and a retired twin is told apart from the survivor, at once.
        refresh_tenant_caches(self.tenant_state)
        logger.info(f"Tenant '{match}' deleted (users detached).")
        return detached

    def set_active_tenant(self, tenant_id: str):
        """Switch the active tenant view and mark state for saving."""
        self.system_state["active_tenant"] = tenant_id
        logger.info(f"Active tenant switched to: {tenant_id}")
        self._mark_dirty()

    def map_tenant_resource(self, tenant_id: str, resource_id: str, metadata: Dict):
        """
        Maps a resource to a tenant.
        The resource itself is system-level, but the mapping is tenant-level.
        """
        # Create the resource record if needed and record its tenant and metadata.
        resources = self.system_state.setdefault("resources", {})
        if resource_id not in resources:
            resources[resource_id] = {}

        resources[resource_id].update({
            "tenant_id": tenant_id,
            "metadata": metadata
        })
        self._mark_dirty()

    # --- Quota Management ---

    def get_quota(self, tenant_id: str, resource_type: str) -> int:
        """Return a tenant's quota for ``resource_type`` (0 if unknown)."""
        # Unknown tenants have no quota.
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            return 0
        return tenant.get("quotas", {}).get(resource_type, 0)

    def assign_user_to_tenant(self, user_id: str, tenant_id: str):
        """Assigns a user to a specific tenant. Users can belong to multiple
        tenants. Raises ValueError for a blank tenant id: a blank grant names
        no tenant, and as a picker selection it would read as no selection."""
        if tenant_id is None or not str(tenant_id).strip():
            raise ValueError("tenant id is blank")
        # Create the user record if needed.
        users = self.system_state.setdefault("users", {})
        if user_id not in users:
            users[user_id] = {"permissions": {}, "updated_at": time.time()}

        # Make sure the user has a tenants list.
        user_data = users[user_id]
        if "tenants" not in user_data:
            user_data["tenants"] = []

        # Add the tenant if missing, then log and save.
        if tenant_id not in user_data["tenants"]:
            user_data["tenants"].append(tenant_id)
            logger.info(f"User {user_id} assigned to tenant {tenant_id}")
            self.save_state()

    def remove_user_from_tenant(self, user_id: str, tenant_id: str):
        """Removes a user from a specific tenant: every grant that names it,
        its exact id or another spelling the access checks take for it
        (access.tenant_among). The exact id of a twin names that twin and
        stays."""
        # Lazy import: access is a leaf module, state stays importable alone.
        from access import tenant_among
        # Remove the tenant from the user's list, then log and save.
        users = self.system_state.get("users", {})
        if user_id in users:
            user_data = users[user_id]
            tenants = user_data.get("tenants", [])
            kept = [t for t in tenants if t != tenant_id and not tenant_among(t, [tenant_id])]
            if len(kept) != len(tenants):
                user_data["tenants"] = kept
                logger.info(f"User {user_id} removed from tenant {tenant_id}")
                self.save_state()

    def ensure_admin_lockout(self) -> bool:
        """Anti-lockout + admin-flag normalization.

        Ensures the first user is a fully-privileged, protected, tenant-free
        admin, and that EVERY admin user carries both admin-flag forms
        (``permissions.role == "admin"`` AND ``permissions.admin == True``).

        The WebUI "System Admin" checkbox reads ``permissions.admin`` while the
        first-run bootstrap and older repair code wrote only ``permissions.role
        == "admin"``. A role-only admin therefore rendered as a *non-admin* in
        the users table, and editing that row submitted ``{admin: false, ...}``
        with no ``role`` — silently demoting a non-protected admin and locking
        them out of setup/logs/system. Keeping both forms in sync on every
        startup/update, and on every user write, closes that gap.

        Returns True if state was modified (the caller should ``save_state()``).
        Does not create new admins — it only reconciles the two forms for users
        that are already admin by either measure.
        """
        # Nothing to do without users.
        users = self.system_state.get("users", {})
        if not users:
            return False
        changed = False

        def _as_admin(perm):
            """Return a copy of ``perm`` with both admin-flag forms set."""
            perm = dict(perm or {})
            perm["role"] = "admin"
            perm["admin"] = True
            return perm

        # The first user must be a fully-flagged admin.
        first_uid = next(iter(users))
        first = users[first_uid]
        p = first.get("permissions", {})
        # Give the first user both admin-flag forms if either is missing.
        if not (p.get("admin") or p.get("role") == "admin"):
            first["permissions"] = _as_admin(p)
            changed = True
        elif not p.get("admin") or p.get("role") != "admin":
            first["permissions"] = _as_admin(p)
            changed = True
        # It must also be protected and tenant-free.
        if not first.get("protected"):
            first["protected"] = True
            changed = True
        if first.get("tenants"):
            first["tenants"] = []
            changed = True

        # Reconcile the two admin-flag forms on every admin user so the UI
        # checkbox and _is_admin() can never diverge.
        for u in users.values():
            up = u.get("permissions", {})
            if (up.get("admin") or up.get("role") == "admin") and (
                not up.get("admin") or up.get("role") != "admin"
            ):
                u["permissions"] = _as_admin(up)
                changed = True
            # Defensive: a tenant_admin record must never carry a stray ``admin``
            # flag — that would make is_admin() True (an accidental Global
            # escalation). The role is authoritative for the tier; strip it.
            if up.get("role") == "tenant_admin" and up.get("admin"):
                up.pop("admin", None)
                changed = True

        # Log when anything was changed.
        if changed and not getattr(self, "_preview_admin_lockout", False):
            logger.warning(
                f"Anti-lockout: ensured admin/protected/no-tenant on '{first_uid}' "
                f"and reconciled admin flags across all admin users"
            )
        return changed
