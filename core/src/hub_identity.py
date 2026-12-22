"""Install-UUID identity tracking for the LM Hub (clone/rename detection)."""

# Postpone evaluation of type hints so annotations are never evaluated at runtime.
from __future__ import annotations

# Standard-library logging; [identity] warnings go to the hub log.
import logging
# time.time() timestamps reimage bursts and checks how recently a spoke was seen.
import time
# Type hints only.
from typing import Dict, Optional

# Use the hub's main logger so identity events appear with other hub output.
logger = logging.getLogger("Hub")

# Clone-collision backstop: a single box being re-imaged is a rare, one-shot
# event, but N clones sharing a golden .env each present a DIFFERENT install_uuid
# under the SAME guid and "reimage" it in a tight burst. More than
# _CLONE_REIMAGE_THRESHOLD reimages of one guid within _CLONE_REIMAGE_WINDOW_S is
# treated as a clone collision (multiple live boxes on one identity) and alerted.
_CLONE_REIMAGE_WINDOW_S = 120
_CLONE_REIMAGE_THRESHOLD = 3

# Shared-install_uuid collision guard: N boxes cloned from one Proxmox
# template share the SAME SMBIOS/DMI product UUID *and* the SAME golden .env
# secret, so each presents an identical install_uuid under a DIFFERENT
# operator-chosen spoke_id. Because the secret is genuinely shared, the CC2
# proof-of-old-secret gate passes, and the clone-and-rename MIGRATION fires —
# handing whichever box connected last the other's approval + tenant binding +
# key material (cross-tenant identity theft), then the two flap the identity
# back and forth on every reconnect, each knocking the other offline / no-key.
# A genuine clone-and-rename is SEQUENTIAL: the old box is retired (its socket
# is gone) before the renamed box reconnects. So an old id that is still LIVE
# (or seen within this window) when a new id claims its uuid is two concurrent
# boxes = a collision, not a rename → refuse the migration, keep the real owner
# intact, and hold the new id pending until it presents a unique identity.
_UUID_COLLISION_LIVE_WINDOW_S = 90

# Key-binding check: a session secret alone used to be sufficient proof of
# identity — the install_uuid was consulted only to EXCUSE a *failed* auth
# (``_is_approved_install_reconnect``) or to prove a rename, never to contradict
# a *successful* one. That left key theft without image theft silent: an
# attacker who obtained only the secret (leaked backup/log/config export, not a
# wholesale copy of the state directory) could authenticate from anywhere, and
# because a valid key arriving under a DIFFERENT uuid matches the "new UUID
# reusing a known id" case, the hub classified it as a benign ``reimaged``
# lifecycle event. Binding the secret to the install_uuid the hub already
# recorded closes that: the uuid is now corroborating evidence on success as
# well as on failure.
#
# Enforcement is deliberately split by whether the recorded owner is still LIVE,
# mirroring ``_is_uuid_collision``:
#   * owner live  → unambiguous (the real box is connected right now). The
#     newcomer is DENIED, matching the established duplicate-connection policy
#     of keeping the live spoke and rejecting the challenger.
#   * owner idle  → indistinguishable from a legitimate re-image that preserved
#     the secret, so it is OBSERVE-ONLY by default (record + alert, allow the
#     connection) and only denied when the operator opts in to strict mode.
# Like ``_note_uuid_collision`` this never drives an auto-block: the usual cause
# of a surprising identity claim in this fleet is a clone-template/imaging
# mistake, and NSG-blocking a site's egress IP over one would be a self-inflicted
# outage. It records + alerts and lets the operator act.
_UUID_BINDING_LIVE_WINDOW_S = _UUID_COLLISION_LIVE_WINDOW_S


def _subspoke_role(spoke_id: str, hostname: str,
                   parent_spoke_id: Optional[str], meta: dict) -> str:
    """Role suffix of a multi-role agent's role sub-spoke, or "" for a base spoke.

    A role sub-spoke reports the SAME hostname as its base agent, so the
    role is what keeps their display names apart. Sources, most explicit
    first: the parent id claimed on this connect (id ``{parent}-{role}``,
    the same prefix test _link_role_subspoke uses), the ``role_name`` that
    _link_role_subspoke stamped on an earlier connect, then the legacy
    ``{hostname}-{role}`` id shape. The last one alone missed the generic
    agent's ``agent-{host}-{role}`` ids, so those sub-spokes were named
    with the bare hostname, identical to their parent.
    """
    sid = spoke_id or ""
    # Explicit parent claim on this connect.
    if parent_spoke_id and sid.startswith(parent_spoke_id + "-"):
        return sid[len(parent_spoke_id) + 1:]
    # Role stamped by an earlier _link_role_subspoke.
    if meta.get("role_name"):
        return str(meta["role_name"])
    # Legacy "{hostname}-{role}" id.
    if hostname and sid.lower().startswith(hostname.lower() + "-"):
        return sid[len(hostname) + 1:]
    return ""


def _auto_display_name(hostname: str, role: str) -> str:
    """Display name the hub derives for a spoke from its declared hostname:
    the hostname itself, or ``{hostname}-{role}`` for a role sub-spoke."""
    return f"{hostname}-{role}" if role else hostname


def _hub_derived_name(meta: dict, candidates: set) -> bool:
    """True when a stored display name is one the hub derived from a hostname.

    Rows marked ``auto`` match exactly. Rows from before provenance was
    recorded (no marker) match ignoring case: the owner confirmed those names
    were seeded from the install-time hostname and must follow a host rename.
    A name marked ``operator`` (or any other source) never matches.
    """
    name = meta.get("display_name") or ""
    if meta.get("display_name_source") == "auto":
        return name in candidates
    if meta.get("display_name_source") is None:
        return name.lower() in {c.lower() for c in candidates}
    return False


def _previous_auto_names(old_host: str, hostname: str, role: str) -> set:
    """Return old names that may have been derived by the hub.

    The caller must also check the persisted name marker (see
    ``_hub_derived_name``); these values alone cannot distinguish an operator
    name that happens to match a host.
    The set holds:
      * the last recorded hostname, bare or ``{old}-{role}``;
      * for a role sub-spoke, the bare current hostname (the legacy seed
        shared with its base agent, before sub-spokes got ``-{role}``);

    Do not infer a name from an ``agent-`` id: installers allow operators to
    pin arbitrary ids, so the suffix may itself be an operator-assigned name.
    """
    names = set()
    # Last recorded hostname.
    if old_host:
        names.add(old_host)
        if role:
            names.add(f"{old_host}-{role}")
    # Legacy bare-hostname sub-spoke seed.
    if role and hostname:
        names.add(hostname)
    return names


class HubIdentityMixin:
    """Correlate spokes/agents by stable install_uuid so a cloned+renamed box is
    recognized and its approval / tenant binding / per-agent config / key
    material are migrated to the new id, with the rename surfaced as a lifecycle
    event. State (``self.install_uuid_index`` etc.) is owned by
    ``LabManagerHub.__init__``."""

    # ── Install-UUID identity tracking (clone/rename detection) ──────────────────
    # Spokes/agents report a stable install_uuid (minted at first start, persisted
    # in their .env) + their current OS hostname on every connect. The hub
    # correlates by UUID so a cloned+renamed box is recognized, its approval /
    # tenant binding / per-agent config is carried over to the new id, and the
    # rename is reported as a lifecycle event (visible in Setup → diagnostics).
    # Three cases: same UUID + new id → identity_changed + migrate; same id +
    # new hostname → hostname_changed; new UUID reusing a known id → reimaged.
    def _rebuild_install_uuid_index(self) -> None:
        """Rebuild the install_uuid → id index from persisted metadata on load."""
        # install_uuid -> id map.
        idx: Dict[str, str] = {}
        # Spokes record their install_uuid in module_metadata.
        for sid, meta in self.state.system_state.get("module_metadata", {}).items():
            iu = (meta or {}).get("install_uuid")
            if iu:
                idx[iu] = sid
        # Agents record theirs in agent_config.
        for aid, cfg in self.state.system_state.get("agent_config", {}).items():
            iu = (cfg or {}).get("install_uuid")
            if iu:
                idx[iu] = aid
        # Replace the index in one step.
        self.install_uuid_index = idx

    def _note_reimage_collision(self, guid: str) -> None:
        """Backstop alert for cloned boxes stepping on each other.

        The client-side machine-binding (``_ensure_install_uuid``) normally makes a
        clone mint its own identity, so hitting this means multiple boxes are still
        presenting the SAME guid (e.g. clones that share a machine fingerprint too).
        Each such clone 'reimages' the guid with its own install_uuid, so a burst of
        reimages on one guid == a live collision. Raise ONE loud, deduplicated
        warning + spoke event so the operator strips identity on the image rather
        than chasing a flapping spoke."""
        try:
            # Reimage timestamps for this guid, plus now.
            hist = self._recent_reimages.setdefault(guid, [])
            now = time.time()
            hist.append(now)
            # Keep only reimages inside the window.
            cutoff = now - _CLONE_REIMAGE_WINDOW_S
            hist[:] = [t for t in hist if t >= cutoff]
            # Too many in the window: warn loudly and record a spoke event.
            if len(hist) >= _CLONE_REIMAGE_THRESHOLD:
                logger.warning(
                    "[identity] CLONE COLLISION: guid %s reimaged %d× in %ds — "
                    "multiple boxes are presenting the SAME identity (a cloned "
                    ".env). They flap over one connection. Fix: strip identity on "
                    "the golden image (prep_for_imaging.sh), or delete this spoke "
                    "and let the boxes re-onboard as distinct ids.",
                    guid, len(hist), _CLONE_REIMAGE_WINDOW_S)
                self.record_spoke_event(
                    guid, "clone_collision",
                    f"{len(hist)} reimages in ≤{_CLONE_REIMAGE_WINDOW_S}s — "
                    "multiple boxes sharing one identity")
                hist.clear()  # dedupe until it re-accumulates
        # Alerting must never break the connect path.
        except Exception:
            pass

    def _is_uuid_collision(self, old_id: str, new_pk: str) -> bool:
        """True when ``old_id`` and ``new_pk`` are two DISTINCT boxes CONCURRENTLY
        alive on ONE install_uuid — a clone-template collision, NOT a
        clone-and-rename.

        A genuine rename is sequential: the old box is retired (its WebSocket is
        gone) before the renamed box reconnects, so migrating its approval/key is
        correct. A shared-uuid collision keeps the old box ONLINE while a sibling
        (same golden .env → same secret, which passes the CC2 proof gate) connects
        under a new id claiming the same uuid — migrating would steal the old box's
        approval/tenant/key (cross-tenant) and flap both spokes. We refuse the
        migration whenever the old id is still live, was seen very recently, or is
        bound to a DIFFERENT tenant than an already-tenant-bound new id.

        Fails CLOSED (treat as a collision → no migration): if we cannot positively
        rule out a concurrent collision, the safe outcome is to leave the real
        owner intact and hold the new id pending, never to auto-hand over keys."""
        try:
            # The old id's primary key; the same box is never a collision.
            old_pk = self._primary_key(old_id)
            if old_pk == new_pk:
                return False
            # (1) The old id still holds a live connection → both boxes are up now.
            if self.active_connections.get(old_pk) is not None:
                return True
            # (2) The old id was seen within the concurrency window → it did not
            #     retire for a reboot cycle the way a real rename does.
            try:
                last = (self.state.get_spoke_last_seen() or {}).get(old_pk)
            except Exception:  # noqa: BLE001
                last = None
            if last and (time.time() - float(last)) < _UUID_COLLISION_LIVE_WINDOW_S:
                return True
            # (3) Both ids are already bound to DIFFERENT tenants → a real rename
            #     never changes tenant; this is a cross-tenant clone claim.
            #     Compared exactly as stored, not as same_tenant compares: any
            #     other spelling (a legacy " ACME " twin, or "acme") counts as
            #     another tenant, so the claim fails closed.
            from access import raw_tenant_id
            try:
                old_tenant = raw_tenant_id(self.state.get_spoke_tenant(old_pk))
                new_tenant = raw_tenant_id(self.state.get_spoke_tenant(new_pk))
            except Exception:  # noqa: BLE001
                old_tenant = new_tenant = ""
            if old_tenant and new_tenant and old_tenant != new_tenant:
                return True
            return False
        except Exception:  # noqa: BLE001 — fail closed (no silent key handover)
            return True

    # Short uuid prefix for messages (never log the whole identifier).
    def _note_uuid_collision(self, old_id: str, new_id: str,
                             install_uuid: str) -> None:
        """Record + loudly alert a shared-install_uuid collision (two live boxes,
        one uuid) whose identity migration we just REFUSED. Deduplicated is not
        needed here — the refusal short-circuits before any state mutation, and
        the event is recorded on both ids so whichever the operator is triaging
        shows why the new box is stuck pending."""
        try:
            short = (install_uuid or "")[:8]
            # Loud warning explaining the refusal and the fix.
            logger.warning(
                "[identity] INSTALL_UUID COLLISION: %s claimed install_uuid %s… "
                "while its current owner %s is still live — refusing identity "
                "migration (would hand %s the approval/tenant/key of %s, possibly "
                "cross-tenant, and flap both offline). Fix: regenerate the "
                "duplicate machine uuid (Proxmox clone-template / cloned golden "
                ".env). The new id stays pending until it presents a unique "
                "identity.", new_id, short, old_id, new_id, old_id)
            # Record the event on both ids so either one shows why.
            self.record_spoke_event(
                old_id, "install_uuid_collision",
                f"{new_id} claimed this box's install_uuid while it is still live "
                f"— migration refused (shared uuid / clone-template)")
            self.record_spoke_event(
                new_id, "install_uuid_collision",
                f"shares install_uuid with live spoke {old_id} — left pending; "
                f"regenerate this box's machine uuid")
        # Alerting must never break the connect path.
        except Exception:  # noqa: BLE001
            pass

    def _recorded_install_uuid(self, pk: str) -> str:
        """The install_uuid the hub currently has on record for ``pk``.

        Must be sampled BEFORE ``_reconcile_spoke_identity`` runs: reconcile
        persists the presented uuid (and may repoint the index), so afterwards
        the recorded value has already been overwritten with whatever the caller
        claimed and no comparison is possible."""
        try:
            # Read the uuid from the spoke's metadata; any error means "none recorded".
            mm = self.state.system_state.get("module_metadata", {}) or {}
            return ((mm.get(pk, {}) or {}).get("install_uuid") or "").strip()
        except Exception:  # noqa: BLE001
            return ""

    def _uuid_binding_owner_live(self, pk: str) -> bool:
        """True when the install recorded under ``pk`` is connected now (or was
        within the concurrency window) — i.e. the legitimate owner is present, so
        a second box authenticating as it cannot be that same box returning.

        Fails CLOSED (treat as live): if liveness cannot be established we prefer
        to deny the challenger over admitting a possible key thief; the real
        spoke reconnects on its next retry."""
        try:
            # Connected right now.
            if self.active_connections.get(pk) is not None:
                return True
            # No inner try: a state fault must reach the outer handler and fail
            # CLOSED. Swallowing it here would silently downgrade "unknown" to
            # "not live" — the exact opposite of the documented posture.
            last = (self.state.get_spoke_last_seen() or {}).get(pk)
            return bool(last and (time.time() - float(last)) < _UUID_BINDING_LIVE_WINDOW_S)
        except Exception:  # noqa: BLE001
            return True

    def _verify_install_uuid_binding(self, spoke_id: str, pk: str,
                                     presented_uuid: str, prev_uuid: str,
                                     peer_ip: Optional[str] = None) -> bool:
        """Validate a SUCCESSFUL key auth against the install_uuid on record.

        Returns True to allow the connection, False to deny it. Call only after
        the secret has verified — this exists to catch a valid key presented by
        the wrong install, not to add another way for a bad secret to fail.

        ORDERING CONTRACT: call this BEFORE anything that persists the presented
        identity (on the spoke path, before ``_reconcile_spoke_identity``).
        Reconcile repoints ``install_uuid_index``, overwrites the recorded uuid
        and can re-arm the guid; adjudicating after it would bake in the very
        claim being refused, and the legitimate install would then mismatch on
        its next reconnect — letting an attacker lock out the real box with a
        single refused connection. This method itself mutates nothing, so it is
        safe to call at any point once the key is known good.

        Allowed unconditionally (no baseline / no claim to check):
          * no recorded uuid — a legacy or first-connect spoke; there is nothing
            to bind to yet and refusing would lock out the existing fleet.
          * no presented uuid — the agent documents returning '' when the guid
            file cannot be read or written, so an absent uuid is an expected
            degraded state, not a signal. Recorded as an anomaly (a spoke that
            previously had a guid should normally still send it) but allowed,
            because failing closed here would take out any spoke with a
            read-only or full state directory.
          * presented == recorded — the normal path, silent.

        A MISMATCH is the interesting case: a valid secret under a different
        install than the one the hub bound it to. Denied when the recorded owner
        is live, observe-only otherwise (see ``_UUID_BINDING_LIVE_WINDOW_S``).

        Known gap: the baseline is read through ``_primary_key``, which resolves
        name→guid via the in-memory ``spoke_id_alias``. Immediately after a hub
        restart that alias is empty, so an armed spoke reconnecting BY NAME has
        no recoverable baseline until reconcile re-arms it — the first connect
        after a restart is therefore unbound. Steady state (the alias armed by
        the legitimate spoke's own reconnect) is covered."""
        try:
            # Normalise both values.
            presented = (presented_uuid or "").strip()
            recorded = (prev_uuid or "").strip()
            # Nothing on record: allow (legacy/first connect).
            if not recorded:
                return True
            # No uuid presented: allow, but record it as an anomaly.
            if not presented:
                self._note_uuid_binding_event(
                    spoke_id, pk, presented, recorded, peer_ip, denied=False,
                    detail="authenticated without an install_uuid although one is "
                           "on record (agent guid file unreadable, or a client "
                           "replaying only the session key)")
                return True
            # Matches: normal case.
            if presented == recorded:
                return True

            # Mismatch: deny if the owner is live or strict mode is on; always record it.
            owner_live = self._uuid_binding_owner_live(pk)
            strict = self._uuid_binding_strict()
            denied = owner_live or strict
            self._note_uuid_binding_event(
                spoke_id, pk, presented, recorded, peer_ip, denied=denied,
                detail=("the recorded install is still live — a returning box "
                        "cannot also be connected as itself"
                        if owner_live else
                        ("no live owner to corroborate; strict binding enforced"
                         if strict else
                         "no live owner — indistinguishable from a re-image that "
                         "kept its secret, so the connection is allowed and only "
                         "reported (set security.uuid_binding_strict to deny)")))
            # True allows the connection.
            return not denied
        except Exception:  # noqa: BLE001 — a bookkeeping fault must never strand
            # a legitimate spoke; the secret already verified.
            logger.debug("[identity] install_uuid binding check skipped", exc_info=True)
            return True

    def _uuid_binding_strict(self) -> bool:
        """Operator opt-in to deny a uuid mismatch even when no live owner
        corroborates it. Default False: observe first, enforce once the fleet is
        known to report guids cleanly (same staged posture as ``auto_block``)."""
        try:
            # Read global_config.security.uuid_binding_strict; any error means "not strict".
            cfg = (self.state.get_global_config() or {}).get("security", {}) or {}
            return bool(cfg.get("uuid_binding_strict"))
        except Exception:  # noqa: BLE001
            return False

    def _note_uuid_binding_event(self, spoke_id: str, pk: str, presented: str,
                                 recorded: str, peer_ip: Optional[str],
                                 denied: bool, detail: str) -> None:
        """Record + alert an install_uuid binding anomaly on a successful auth.

        Deliberately does NOT auto-block the IP (severity stays below the
        ``critical`` threshold that drives an NSG block in ``note_anomaly``):
        the most common real-world cause of a surprising identity claim in this
        fleet is a cloning/imaging mistake, and cutting off the site's egress
        would turn a misconfiguration into an outage. Never raises."""
        try:
            # Short uuid prefixes and the verdict for messages.
            short_p = (presented or "-")[:8]
            short_r = (recorded or "-")[:8]
            verb = "DENIED" if denied else "ALLOWED (observe-only)"
            # Loud warning with guidance for the operator.
            logger.warning(
                "[identity] INSTALL_UUID BINDING MISMATCH: %s presented a VALID "
                "session key with install_uuid %s… but the hub has %s… on record "
                "— %s. %s. This is the signature of a session key used from an "
                "install the hub did not issue it to (key theft without image "
                "theft) — or of a re-image/restore that preserved the secret. "
                "Verify the box before re-approving; rotate the spoke's key if "
                "you cannot account for it.",
                spoke_id, short_p, short_r, verb, detail)
            # Record a spoke event.
            self.record_spoke_event(
                pk, "install_uuid_binding_mismatch",
                f"valid key presented with install_uuid {short_p}… but "
                f"{short_r}… is on record — {verb}; {detail}")
            # Report to the threat monitor (if present) at "warning" severity, so no auto-block.
            tm = getattr(self, "threat_monitor", None)
            if tm:
                tm.note_anomaly(
                    "install_uuid_binding_mismatch",
                    detail=(f"spoke {spoke_id} authenticated with a valid key under "
                            f"install_uuid {short_p}… (recorded {short_r}…) — {verb}"),
                    ip=peer_ip, severity="warning",
                    meta={"spoke_id": spoke_id, "presented_uuid": short_p,
                          "recorded_uuid": short_r, "denied": denied})
        # Alerting must never break the connect path.
        except Exception:  # noqa: BLE001
            pass

    # Sentinel in system_state marking that the one-shot persisted-blob
    # guid migration has already run (see ``_migrate_persisted_blobs_to_guid``).
    _GUID_BLOB_MIGRATION_SENTINEL = "guid_blob_migration_done"

    def _migrate_persisted_blobs_to_guid(self) -> None:
        """One-shot boot migration: re-key the persisted guid-keyed-at-read
        blobs (``simulations_cache`` + mailbox ``spoke_queues``/``pending_ack``
        + ``spoke_last_seen``) from raw connect-id → guid for OFFLINE spokes.

        These blobs are read through ``_primary_key`` (the Simulations API,
        ``clear_spoke``, ``flush_mailbox`` all resolve name→guid), but in the
        pre-guid era they were written RAW, so a spoke that is OFFLINE at boot
        stays RAW-keyed until it reconnects and ``_arm_guid_primary`` fires —
        meaning its cached simulations payload / queued messages / last-seen
        would be missed on every read until then. This folds them into the
        guid key space once, at boot, pivoting on ``module_metadata.install_uuid``
        (which is RAW-keyed at boot for offline spokes, with the guid as a
        value). Idempotent (re-keying a guid key is a no-op); sentinel-guarded
        so it runs once. Best-effort, non-raising — the lazy arm + reconcile
        remain authoritative per-spoke.

        Persistence is eventual: ``state._mark_dirty`` (sentinel +
        ``spoke_last_seen``), the simulations-cache debounced flush
        (``_sim_cache_dirty``), and the mailbox retry-loop ``_asave`` flush the
        re-keyed blobs. A crash before the next save just re-runs this (no-op
        for already-guid keys).
        """
        # Already done: nothing to do.
        ss = self.state.system_state
        if ss.get(self._GUID_BLOB_MIGRATION_SENTINEL):
            return
        # Stores to re-key: metadata, last-seen, simulations cache and mailbox.
        md = ss.get("module_metadata", {})
        sls = ss.get("spoke_last_seen", {})
        sc = getattr(self, "simulations_cache", None)
        mb = getattr(self, "mailbox", None)
        # Count of entries moved.
        moved = 0
        # Each offline spoke whose metadata names a guid different from its key.
        for raw_sid, meta in list(md.items()):
            guid = (meta or {}).get("install_uuid")
            if not guid or guid == raw_sid:
                continue
            # Move its cached simulations payload.
            if isinstance(sc, dict) and raw_sid in sc:
                sc[guid] = sc.pop(raw_sid)
                moved += 1
            # Move its mailbox queues.
            if mb is not None:
                try:
                    if mb.rename_spoke_inplace(raw_sid, guid):
                        moved += 1
                except Exception:  # noqa: BLE001
                    logger.warning("[identity] boot mailbox re-key %s→%s failed",
                                   raw_sid, guid)
            # Move its last-seen time.
            if raw_sid in sls:
                sls[guid] = sls.pop(raw_sid)
                moved += 1
        # Mark the migration done and mark state for saving.
        ss[self._GUID_BLOB_MIGRATION_SENTINEL] = True
        self.state._mark_dirty()
        # Nudge the debounced simulations-cache flush so the re-keyed payload
        # persists without waiting for the next spoke push.
        if moved and isinstance(sc, dict) and hasattr(self, "_sim_cache_dirty"):
            try:
                self._sim_cache_dirty = True
            except Exception:  # noqa: BLE001
                pass
        # Log only if something moved.
        if moved:
            logger.info("[identity] boot guid-blob migration re-keyed %d entry(ies)",
                        moved)

    def _primary_key(self, spoke_id: str) -> str:
        """The key this spoke's routing/approval/crypto/mailbox state lives
        under.

        Returns the guid once the spoke has been lazily migrated to
        guid-primary (recorded in ``spoke_id_alias``), else ``spoke_id``
        (legacy — the fail-safe). A spoke still CONNECTS by its
        operator-chosen spoke_id (the auth-frame id), so this is the single
        resolve point mapping that connect-id to the guid-keyed state. With
        ``spoke_id_alias`` empty (before the Phase 2b migration trigger arms)
        this returns ``spoke_id`` for every spoke → identical to today.
        """
        # Alias lookup; unknown ids map to themselves.
        return self.spoke_id_alias.get(spoke_id, spoke_id)

    def _agent_primary_key(self, agent_id: str) -> str:
        """The key a relayed agent's hub-side state lives under.

        Mirrors ``_primary_key`` for the agent-relay path: returns the guid once
        the agent has been lazily migrated to guid-primary (recorded in
        ``agent_id_alias``), else ``agent_id`` (the fail-safe). A relayed agent
        still reports its self-chosen ``agent_id`` (the name the spoke knows it
        by) on every AGENT_RELAY_UP frame; the guid is the hub-internal primary
        key, translated to the raw name at the relay boundary (option (b)).
        With ``agent_id_alias`` empty (before the B2 arm fires) this returns
        ``agent_id`` for every agent → identical to today.
        """
        # Alias lookup; unknown ids map to themselves.
        return self.agent_id_alias.get(agent_id, agent_id)

    def _agent_relay_name(self, agent_id: str) -> str:
        """Translate an agent primary key (guid) OR raw name to the raw name the
        spoke knows the agent by — for the relay envelope ``target_agent_id``
        (option b: guid is the hub-side key, the wire name stays raw).

        Idempotent: a raw name pre-arm resolves to itself; a guid post-arm
        resolves via ``agent_info[guid]["agent_id"]`` (the raw name stored at the
        AGENT_RELAY_UP write site); an unknown / offline id falls back to itself
        so a relay to a just-disconnected agent still targets the right name.
        """
        # The raw name stored with the agent's info, if known.
        apk = self._agent_primary_key(agent_id)
        name = (self.agent_info.get(apk) or {}).get("agent_id")
        if name:
            return name
        # agent_info not (re)populated yet → reverse the name→guid alias.
        for raw, guid in (getattr(self, "agent_id_alias", {}) or {}).items():
            if guid == apk and raw != apk:
                return raw
        return agent_id

    def _reconcile_spoke_identity(self, new_id: str, install_uuid: str,
                                  hostname: str, is_agent: bool = False,
                                  parent_spoke_id: Optional[str] = None,
                                  migrate_if: bool = True) -> None:
        """Detect a clone-and-rename on connect and migrate state to the new id.

        Called from handle_connection (spokes) and _handle_agent_relay_up (agents).
        Emits ``identity_changed`` / ``hostname_changed`` / ``reimaged`` lifecycle
        events. Safe to call with an empty install_uuid (.env unwritable): it only
        records hostname when known, no correlation.

        Display name: seeded from the declared hostname on first contact
        (``{hostname}-{role}`` for a role sub-spoke), and moved to the new
        hostname on a host rename while it is still a hub-derived name
        (``_previous_auto_names``). An operator rename is never overwritten.
        ``parent_spoke_id`` is the parent a spoke claims at auth (role
        sub-spokes); for spokes it only feeds the role in that name.

        CC2 guard: the spoke path passes ``migrate_if`` set by the caller ONLY
        when the connecting box proved it owns the OLD id's secret (verified in
        handle_connection via ``get_valid_key(old_id, secret)`` before this call).
        A known install_uuid under a NEW id WITHOUT that proof is NOT migrated —
        new_id is recorded as a fresh spoke (pending approval / PSK) and the index
        stays on the real (old) id, so a bare UUID + new spoke_id can no longer
        inherit the victim's approval + a freshly minted session key. The agent
        relay path is post-auth and migrates unconditionally (default True).
        """
        # Nothing to do without an id.
        if not new_id:
            return
        # Agents have their own reconcile path.
        if is_agent:
            self._reconcile_agent_identity(new_id, install_uuid, hostname, parent_spoke_id)
            return
        # Cold-restart re-arm: the install_uuid_index is rebuilt guid-keyed on
        # load (module_metadata is guid-keyed post-arm), but spoke_id_alias is
        # in-memory (empty after a hub restart). If this uuid is already indexed
        # to itself (== the guid), this is an armed spoke reconnecting BY NAME
        # after a restart — pre-arm the alias so new_pk resolves to the guid and
        # the clone-rename check below sees old_id == new_pk (no spurious
        # guid→name reversal + identity_changed on every restart). Idempotent
        # with the lazy arm at the end. Skipped when the uuid is unset, when the
        # spoke already has an alias, or when new_id IS the guid (nothing to arm).
        if install_uuid and not self.spoke_id_alias.get(new_id) \
                and self.install_uuid_index.get(install_uuid) == install_uuid \
                and install_uuid != new_id:
            self.spoke_id_alias[new_id] = install_uuid
        # Resolve to the guid primary key once armed (== new_id until the lazy
        # arm at the end of this method flips it). All state ops key through
        # new_pk so a reconnecting spoke — which still DIALS IN by its
        # operator-chosen name — lands on its guid-keyed state instead of
        # re-creating a name-keyed record and splitting. Pre-arm this is just
        # new_id (alias empty), so behavior is identical to today.
        new_pk = self._primary_key(new_id)
        # This spoke's stored metadata and previous hostname/uuid.
        mm = self.state.system_state.setdefault("module_metadata", {})
        meta = mm.get(new_pk, {})
        prev_hostname = meta.get("hostname")
        prev_uuid = meta.get("install_uuid")

        # owns_uuid: whether new_id is allowed to claim this install_uuid (and
        # thus whether we record it into new_id's metadata + repoint the index).
        # False only in the unproven-rename branch below.
        owns_uuid = True
        # Correlate by uuid when one was presented.
        if install_uuid:
            # Which id the uuid was last seen under.
            old_id = self.install_uuid_index.get(install_uuid)
            if old_id and old_id != new_pk:
                if migrate_if and self._is_uuid_collision(old_id, new_pk):
                    # Shared install_uuid across two CONCURRENTLY-LIVE boxes
                    # (Proxmox clone-template + cloned golden .env secret): the
                    # shared secret passes the CC2 proof gate, but this is a
                    # collision, not a rename. Migrating would steal the real
                    # owner's approval/tenant/key (cross-tenant) and flap both
                    # spokes. Refuse: keep old_id intact, hold new_id pending
                    # (owns_uuid=False), do NOT repoint the index.
                    self._note_uuid_collision(old_id, new_pk, install_uuid)
                    owns_uuid = False
                elif migrate_if:
                    # Same install UUID, new id → cloned+renamed spoke WITH proof of
                    # the old id's secret. Migrate so the renamed box keeps its
                    # approval/tenant binding + key material. Target is new_pk
                    # (the primary key) so the chain old_id→new_pk→guid converges
                    # on the guid when the arm below relocates name→guid.
                    self.record_spoke_event(old_id, "identity_changed",
                                            f"was {old_id}, now {new_id} (hostname={hostname or '?'})")
                    self._migrate_spoke_identity(old_id, new_pk)
                    self.record_spoke_event(new_pk, "identity_changed",
                                            f"migrated from {old_id} (hostname={hostname or '?'})")
                    self.install_uuid_index[install_uuid] = new_pk
                else:
                    # CC2 guard: known install_uuid under a NEW id with NO proof
                    # of the old id's secret. Do NOT migrate approval/keys and do
                    # NOT repoint the index — the real (old) id keeps its identity.
                    # new_id is left as a fresh spoke (pending approval / PSK),
                    # never an inheritance. The uuid is not recorded under new_id
                    # so a reload can't drift the index onto it.
                    self.record_spoke_event(new_pk, "identity_rename_unproven",
                                            f"install_uuid seen under {old_id} but no valid secret "
                                            f"for it — migration to {new_id} refused")
                    logger.warning("[identity] %s claimed install_uuid of %s without a "
                                   "valid secret for it — migration refused (CC2 guard).",
                                   new_id, old_id)
                    owns_uuid = False
            elif not old_id:
                # Fresh UUID. If this id slot already had a different UUID, the box
                # was re-imaged (prep-for-imaging wiped the UUID) reusing the id.
                if prev_uuid and prev_uuid != install_uuid:
                    self.record_spoke_event(new_pk, "reimaged",
                                            f"install_uuid {prev_uuid[:8]}… → {install_uuid[:8]}…")
                    self._note_reimage_collision(new_pk)
                    if self.install_uuid_index.get(prev_uuid) == new_pk:
                        del self.install_uuid_index[prev_uuid]
                self.install_uuid_index[install_uuid] = new_pk
            # old_id == new_pk: normal reconnect — nothing to migrate. (Comparing
            # against new_pk, not new_id, is what prevents the arm from ping-
            # ponging state guid↔name every reconnect once the alias is armed:
            # index[uuid]=guid and _primary_key(name)=guid → equal → no rename.)

        # Hostname-change detection (independent of id/uuid change). Covers the
        # pinned-id case where the id is frozen but the OS host was renamed.
        # Skip in the unproven-rename case — we're refusing to recognize new_id,
        # so a fabricated hostname_changed would be misleading.
        if owns_uuid and hostname and prev_hostname and prev_hostname != hostname:
            self.record_spoke_event(new_pk, "hostname_changed",
                                    f"was {prev_hostname}, now {hostname}")

        # Persist current hostname + install_uuid so the next reconnect can diff.
        # install_uuid is recorded only when new_id actually owns it.
        # Values to save.
        _persist = {
            "hostname": hostname or "",
            "install_uuid": (install_uuid or "") if owns_uuid else "",
        }
        # Display name the hub derives from the DECLARED hostname (see
        # _auto_display_name). Re-read after any migration above so a renamed
        # box's carried-over row (and its old hostname) is what we compare.
        _cur = (self.state.system_state.get("module_metadata") or {}).get(new_pk)
        if hostname:
            _old_host = (_cur or {}).get("hostname") or ""
            _role = _subspoke_role(new_id, hostname, parent_spoke_id, _cur or {})
            _auto = _auto_display_name(hostname, _role)
            # Set it (1) on first contact, rather than letting
            # update_module_metadata default display_name to the raw id, which
            # surfaces an opaque guid (or, for a replayed test-feed spoke, its
            # SOURCE id) in the UI; and (2) when a known row still shows a name
            # the hub derived from an older hostname (or the legacy bare-hostname
            # sub-spoke seed). Without (2) a renamed host raised hostname_changed
            # but kept its old name everywhere in the UI. An unmarked legacy
            # name that matches the old hostname (ignoring case) moves too, as
            # the owner directed; an operator-marked name never does.
            if _cur is None:
                _persist["display_name"] = _auto
                _persist["display_name_source"] = "auto"
            elif (_cur.get("display_name_source") in ("auto", None)
                  and _cur.get("display_name") != _auto
                  and _hub_derived_name(_cur, _previous_auto_names(_old_host, hostname, _role))):
                _persist["display_name"] = _auto
                _persist["display_name_source"] = "auto"
        # Save the metadata (update_module_metadata also syncs module_names).
        self.state.update_module_metadata(new_pk, _persist)

        # Lazy guid-primary arm: relocate this spoke's hub-side state from its
        # connect-id (the operator-chosen name) to its stable install_uuid, so
        # the guid becomes the primary key (_primary_key(name)→guid). Idempotent
        # and silent (a key relocation, not a rename — no identity_changed
        # event). Only when the caller proved uuid ownership (owns_uuid); the
        # CC2 unproven-rename branch leaves the spoke name-keyed. See
        # _arm_guid_primary for the re-key contract.
        if owns_uuid and install_uuid:
            self._arm_guid_primary(new_id, install_uuid)

    def _migrate_spoke_identity(self, old_id: str, new_id: str,
                                rekey_agent_composite: bool = True) -> None:
        """Carry a spoke's approval/tenant binding/keys/timeline from old→new id.

        ``rekey_agent_composite``: whether to relocate the ``{spoke}:{agent}``
        composite heartbeat keys whose spoke-prefix matches ``old_id``. True
        for a clone-rename (the spoke now dials in by ``new_id``, so the write
        site — ``_handle_agent_relay_up`` keys the composite by the raw dial-in
        name — writes ``{new_id}:{agent}`` and the re-key must follow). False
        for the guid arm: the spoke STILL dials in by its connect-id name, so
        the composite write site keeps writing ``{name}:{agent}`` and the
        composite must stay name-keyed (agent composites are B2 territory).
        """
        # Nothing to migrate.
        if old_id == new_id:
            return
        # A re-key must not orphan a conservative DPA ownership record.
        import console_dpa_guard
        guard = console_dpa_guard.guard_for(self)
        if (guard.tenants(old_id) or guard.tenants(new_id)
                or any(guard.has_pending_console(sid) for sid in
                       (old_id, new_id, self._primary_key(old_id), self._primary_key(new_id)))):
            raise ValueError("Revoke shared DPA bindings before changing the console identity")
        # Persisted module-keyed state (approved_modules / known_modules /
        # module_names / module_metadata / agent_display_names). The in-memory
        # self.approved_modules + self.known_modules are the SAME objects as the
        # system_state dicts, so rename_module mutates them in place.
        self.state.rename_module(old_id, new_id)
        self.state._mark_dirty()
        # In-memory-only mirrors (not in system_state).
        if old_id in self.spoke_module_types:
            self.spoke_module_types[new_id] = self.spoke_module_types.pop(old_id)
        if old_id in self.spoke_versions:
            self.spoke_versions[new_id] = self.spoke_versions.pop(old_id)
        if old_id in self.spoke_telemetry:
            self.spoke_telemetry[new_id] = self.spoke_telemetry.pop(old_id)
        if old_id in self.spoke_events:
            self.spoke_events[new_id] = self.spoke_events.pop(old_id)
        if old_id in self.spoke_recovery:
            self.spoke_recovery[new_id] = self.spoke_recovery.pop(old_id)
        if old_id in self.rate_limiters:
            self.rate_limiters[new_id] = self.rate_limiters.pop(old_id)
        # An old live connection under the stale id would be evicted/replaced by
        # _install_active_connection under the new id; just drop the stale pointer.
        self.active_connections.pop(old_id, None)
        self.active_connection_key_ids.pop(old_id, None)
        # mTLS registry / binding / enrollment records follow the identity, so a
        # renamed spoke's cert still matches by registered serial.
        for _k in ("mtls_client_certs", "mtls_bound", "mtls_enroll"):
            _d = self.state.system_state.get(_k)
            if isinstance(_d, dict) and old_id in _d and new_id not in _d:
                _d[new_id] = _d.pop(old_id)
        # KeyManager re-key (CRITICAL): without this the new id has no key and the
        # renamed spoke falls into pending-negotiation despite the approval carryover.
        self.key_manager.rename_spoke_keys(old_id, new_id)
        # Composite heartbeat keys for any agents relayed under this spoke. Skipped
        # for the guid arm (see param docstring) so agent composites stay name-keyed.
        if rekey_agent_composite:
            for key in list(self.heartbeat.last_seen.keys()):
                if key.startswith(f"{old_id}:"):
                    self.heartbeat.last_seen[key.replace(f"{old_id}:", f"{new_id}:", 1)] = \
                        self.heartbeat.last_seen.pop(key)
        logger.info(f"[identity] migrated spoke {old_id} → {new_id}")

    def _arm_guid_primary(self, spoke_id: str, install_uuid: str) -> None:
        """Lazily migrate a spoke's hub-side state from its connect-id (the
        operator-chosen name) to its stable ``install_uuid`` (guid) as the
        primary key, so ``_primary_key(spoke_id)`` resolves name→guid.

        Sets ``spoke_id_alias[spoke_id] = install_uuid`` then re-keys every
        name-keyed store name→guid. Idempotent: an already-armed spoke (alias
        set to this guid) is a no-op; a spoke armed to a *different* guid is
        left untouched (a uuid is stable per-install — a mismatch shouldn't
        happen, and thrashing the state would only make it worse).

        Reuses ``_migrate_spoke_identity`` for the bulk re-key (persisted
        module-keyed state + in-memory mirrors + KeyManager keys). Called from
        ``_reconcile_spoke_identity`` BEFORE the connect path registers the
        spoke / installs its live websocket, so:

        * ``_migrate_spoke_identity``'s ``active_connections.pop(name)`` is a
          safe no-op (no connection is installed yet at arm time — the live ws
          is installed under guid afterward by ``_install_active_connection``,
          which resolves ``_primary_key``).
        * the in-memory mirrors (telemetry / versions / module_types / events /
          recovery / rate_limiters) are empty on a first-connect arm, so their
          re-key is a no-op; on the rare arm that follows a clone-rename chain
          they carry whatever the rename just migrated.

        Silent — no ``identity_changed`` event (this is a key relocation, not a
        rename; the guid is the same box). Agent-side state (agent_config /
        agent_info / agent_logs / the ``{spoke}:{agent}`` heartbeat composite)
        is NOT re-keyed here — that is B2 (agent-relay guid-primary); re-keying
        the agent composite now would split it from its still-name-keyed write
        site (``_handle_agent_relay_up`` writes ``{spoke_id}:{agent_id}`` raw).
        ``spoke_last_seen`` (offline-only contact metadata, module-keyed) is
        re-keyed for accuracy. ``install_uuid_index`` repoints to the guid (the
        new primary key).
        """
        # No uuid, or the id already is the guid: nothing to arm.
        if not install_uuid or install_uuid == spoke_id:
            return
        # Existing alias for this name, if any.
        existing = self.spoke_id_alias.get(spoke_id)
        if existing == install_uuid:
            return  # already armed to this guid — idempotent no-op
        if existing:
            # Armed to a different guid — leave it; a uuid is stable per-install.
            logger.warning("[identity] %s already guid-armed to %s; ignoring %s",
                           spoke_id, existing, install_uuid)
            return
        # Keep the existing identity reachable so an administrator can revoke DPA.
        import console_dpa_guard
        guard = console_dpa_guard.guard_for(self)
        if (guard.tenants(spoke_id) or guard.tenants(install_uuid)
                or any(guard.has_pending_console(sid) for sid in
                       (spoke_id, install_uuid, self._primary_key(spoke_id), self._primary_key(install_uuid)))):
            logger.info("[identity] deferring guid migration while shared DPA bindings remain")
            return
        # Bulk re-key name→guid (state + in-memory + keys). The active-connection
        # pop inside is a safe no-op at arm time (no ws installed yet). Agent
        # composite heartbeat keys are NOT re-keyed (rekey_agent_composite=False):
        # the spoke still dials in by its connect-id name, so the composite write
        # site (_handle_agent_relay_up) keeps writing {name}:{agent}; re-keying to
        # {guid}:{agent} here would split it from the write site. Agent composites
        # stay name-keyed until B2.
        self._migrate_spoke_identity(spoke_id, install_uuid,
                                     rekey_agent_composite=False)
        # Publish the alias only after migration succeeds.
        self.spoke_id_alias[spoke_id] = install_uuid
        # The uuid now indexes to itself (the guid).
        self.install_uuid_index[install_uuid] = install_uuid
        # spoke_last_seen is module-keyed offline-only contact metadata; re-key
        # so a hub reboot doesn't reset this spoke to "Never connected / RED".
        sls = self.state.system_state.get("spoke_last_seen", {})
        if spoke_id in sls:
            sls[install_uuid] = sls.pop(spoke_id)
        # B3: mailbox + simulations_cache are guid-keyed at read sites
        # (clear_spoke / flush_mailbox / the Simulations read API all resolve
        # via _primary_key), so the arm must re-key their name-keyed entries to
        # guid or a reconnecting spoke's offline-queued messages + cached
        # simulations payload land under the stale name and are missed.
        # Mailbox re-key is sync in-place (the arm is sync — called from
        # _reconcile_spoke_identity on the connect path); persistence is
        # eventual (next _asave / retry loop) with the one-shot startup
        # migration as the reboot backstop. ``mailbox`` is guarded so the
        # unit-test arm stubs (no mailbox) still work.
        # Mailbox may be absent in unit tests.
        mb = getattr(self, "mailbox", None)
        if mb is not None:
            try:
                mb.rename_spoke_inplace(spoke_id, install_uuid)
            except Exception:  # noqa: BLE001
                logger.warning("[identity] mailbox re-key %s→%s failed", spoke_id, install_uuid)
        # Move the cached simulations payload.
        sim_cache = getattr(self, "simulations_cache", None)
        if isinstance(sim_cache, dict) and spoke_id in sim_cache:
            sim_cache[install_uuid] = sim_cache.pop(spoke_id)
        # Mark state for saving and log.
        self.state._mark_dirty()
        logger.info("[identity] armed guid-primary %s → %s", spoke_id, install_uuid)

    def _reconcile_agent_identity(self, new_id: str, install_uuid: str,
                                  hostname: str, parent_spoke_id: Optional[str]) -> None:
        """Agent counterpart of _reconcile_spoke_identity for relayed pxmx agents.

        Keys all state ops through ``new_pk = _agent_primary_key(new_id)`` (the
        guid once armed, else the raw name) so a reconnecting agent — which still
        REPORTS its self-chosen ``agent_id`` name on every AGENT_RELAY_UP frame —
        lands on its guid-keyed state instead of re-creating a name-keyed record
        and splitting. Pre-arm ``new_pk == new_id`` (alias empty), so behavior is
        identical to today. The agent relay path is post-auth and migrates
        unconditionally (no CC2 ``migrate_if`` gate — the spoke vouched for the
        agent by relaying it). Arms guid-primary at the end (B2).
        """
        # Nothing to do without an id.
        if not new_id:
            return
        # Cold-restart re-arm (mirror the spoke path): agent_id_alias is in-memory
        # (empty after a hub restart) but install_uuid_index is rebuilt guid-keyed
        # on load (agent_config is guid-keyed post-arm). If this uuid is already
        # indexed to itself (== the guid), this is an armed agent reconnecting BY
        # NAME after a restart — pre-arm the alias so new_pk resolves to the guid
        # and the clone-rename check sees old_id == new_pk (no spurious guid→name
        # reversal + identity_changed on every restart). Idempotent with the
        # lazy arm at the end.
        if install_uuid and not self.agent_id_alias.get(new_id) \
                and self.install_uuid_index.get(install_uuid) == install_uuid \
                and install_uuid != new_id:
            self.agent_id_alias[new_id] = install_uuid
        # This agent's stored config and previous hostname/uuid.
        new_pk = self._agent_primary_key(new_id)
        ac = self.state.system_state.setdefault("agent_config", {})
        cfg = ac.get(new_pk, {})
        prev_hostname = cfg.get("hostname")
        prev_uuid = cfg.get("install_uuid")

        # Correlate by uuid when one was presented.
        if install_uuid:
            # Which id the uuid was last seen under.
            old_id = self.install_uuid_index.get(install_uuid)
            if old_id and old_id != new_pk:
                # Cloned+renamed Proxmox node: carry over per-agent config. Target
                # is new_pk (the primary key) so the chain old_id→new_pk→guid
                # converges on the guid when the arm below relocates name→guid.
                self.record_spoke_event(parent_spoke_id or new_pk, "identity_changed",
                                        f"agent {old_id} → {new_id} (hostname={hostname or '?'})")
                self._migrate_agent_identity(old_id, new_pk, parent_spoke_id)
                self.record_spoke_event(new_pk, "identity_changed",
                                        f"migrated from {old_id} (hostname={hostname or '?'})")
                self.install_uuid_index[install_uuid] = new_pk
            # Fresh uuid: note a re-image if the slot had a different one, then index it.
            elif not old_id:
                if prev_uuid and prev_uuid != install_uuid:
                    self.record_spoke_event(parent_spoke_id or new_pk, "reimaged",
                                            f"agent {new_id} install_uuid {prev_uuid[:8]}… → {install_uuid[:8]}…")
                    if self.install_uuid_index.get(prev_uuid) == new_pk:
                        del self.install_uuid_index[prev_uuid]
                self.install_uuid_index[install_uuid] = new_pk
            # old_id == new_pk: normal reconnect — nothing to migrate. (Comparing
            # against new_pk, not new_id, is what prevents the arm from ping-
            # ponging agent state guid↔name every reconnect once the alias is
            # armed: index[uuid]=guid and _agent_primary_key(name)=guid → equal.)

        # Report a hostname change.
        if hostname and prev_hostname and prev_hostname != hostname:
            self.record_spoke_event(parent_spoke_id or new_pk, "hostname_changed",
                                    f"agent {new_id}: was {prev_hostname}, now {hostname}")

        # Save current hostname and uuid for the next comparison.
        cfg_new = ac.setdefault(new_pk, {})
        # A display name that is just the previous hostname follows the host
        # rename (unpinned pxmx agents use the hostname as their id, and
        # _inherit_agent_tenant seeds display_name with that id and marks it
        # auto. Read after migration so the carried-over row is compared.
        _old_host = cfg_new.get("hostname") or ""
        legacy_name = (self.state.system_state.get("agent_display_names") or {}).get(new_pk)
        if cfg_new.get("display_name_source") == "auto" and not legacy_name \
                and hostname and _old_host and _old_host != hostname \
                and cfg_new.get("display_name") == _old_host:
            cfg_new["display_name"] = hostname
        cfg_new["hostname"] = hostname or ""
        cfg_new["install_uuid"] = install_uuid or ""
        self.state._mark_dirty()

        # Lazy guid-primary arm: relocate this agent's hub-side state from its
        # reported name to its stable install_uuid (guid) so _agent_primary_key
        # resolves name→guid. Idempotent + silent (a key relocation, not a rename
        # — same box, same install_uuid). Mirrors _arm_guid_primary.
        if install_uuid:
            self._arm_agent_guid_primary(new_id, install_uuid, parent_spoke_id)

    def _migrate_agent_identity(self, old_id: str, new_id: str,
                                parent_spoke_id: Optional[str]) -> None:
        """Carry an agent's per-agent config + logs + heartbeat from old→new id.

        ``new_id`` is the agent primary key (guid once armed, else the raw name).
        Parent-spoke-keyed state (``spoke_telemetry`` nested + the
        ``{spoke}:{agent}`` composite heartbeat) resolves the spoke half through
        ``_primary_key(parent_spoke_id)`` so it matches the write site in
        ``_handle_agent_relay_up`` (which keys the composite ``{spoke_pk}:{agent_pk}``
        post-B2). A pre-arm migrate (parent unarmed) lands on the raw name, same
        as today; the next AGENT_HEARTBEAT overwrites the composite with the
        armed form, so a transient mismatch self-heals within ~30s.
        """
        # Nothing to migrate.
        if old_id == new_id:
            return
        # Persisted per-agent config (client_simulation/tenant binding/display_name).
        self.state.rename_agent(old_id, new_id)
        self.state._mark_dirty()
        # Legacy display-name override.
        adn = self.state.system_state.get("agent_display_names", {})
        if old_id in adn:
            adn[new_id] = adn.pop(old_id)
        # In-memory agent logs + telemetry.
        if old_id in self.agent_logs:
            self.agent_logs[new_id] = self.agent_logs.pop(old_id)
        # Agent→spoke index: keep the routing entry under the new id so command
        # relay survives a clone-and-rename. The embedded ``agent_id`` (raw name
        # for relay translation) travels with the dict; the write site in
        # _handle_agent_relay_up refreshes it on the next frame.
        if old_id in self.agent_info:
            self.agent_info[new_id] = self.agent_info.pop(old_id)
        # Parent-spoke-keyed state.
        if parent_spoke_id:
            # Parent spoke's primary key.
            parent_pk = self._primary_key(parent_spoke_id)
            # Move the agent's nested telemetry entry.
            if parent_pk in self.spoke_telemetry:
                nested = self.spoke_telemetry[parent_pk]
                if old_id in nested:
                    nested[new_id] = nested.pop(old_id)
            # Composite heartbeat keys "{spoke_pk}:{agent}".
            old_hb = f"{parent_pk}:{old_id}"
            new_hb = f"{parent_pk}:{new_id}"
            if old_hb in self.heartbeat.last_seen:
                self.heartbeat.last_seen[new_hb] = self.heartbeat.last_seen.pop(old_hb)
        # Move the agent's keys.
        self.key_manager.rename_spoke_keys(old_id, new_id)
        # Log the migration.
        logger.info(f"[identity] migrated agent {old_id} → {new_id}")

    def _arm_agent_guid_primary(self, agent_id: str, install_uuid: str,
                                parent_spoke_id: Optional[str]) -> None:
        """Lazily migrate a relayed agent's hub-side state from its reported name
        to its stable ``install_uuid`` (guid) as the agent primary key, so
        ``_agent_primary_key(agent_id)`` resolves name→guid. Mirrors
        ``_arm_guid_primary`` for the agent-relay path (B2, option b: guid is the
        hub-side key; the relay envelope ``target_agent_id`` stays the raw name).

        Sets ``agent_id_alias[agent_id] = install_uuid`` then re-keys every
        name-keyed agent store name→guid via ``_migrate_agent_identity``:
        agent_config / agent_display_names / agent_logs / agent_info / the
        ``{spoke}:{agent}`` composite heartbeat / the spoke_telemetry nested
        agent entry. Idempotent: already-armed → no-op; armed to a *different*
        guid is left untouched. ``install_uuid_index`` repoints to the guid.
        ``agent_info[guid]["agent_id"]`` holds the raw name (set by the write
        site in _handle_agent_relay_up) for guid→name relay translation.
        """
        # No uuid, or the id already is the guid: nothing to arm.
        if not install_uuid or install_uuid == agent_id:
            return
        # Existing alias for this name, if any.
        existing = self.agent_id_alias.get(agent_id)
        if existing == install_uuid:
            return  # already armed to this guid — idempotent no-op
        if existing:
            # Armed to a different guid — leave it; a uuid is stable per-install.
            logger.warning("[identity] agent %s already guid-armed to %s; ignoring %s",
                           agent_id, existing, install_uuid)
            return
        # Record the alias, re-key the agent's state, and index the uuid to itself.
        self.agent_id_alias[agent_id] = install_uuid
        self._migrate_agent_identity(agent_id, install_uuid, parent_spoke_id)
        self.install_uuid_index[install_uuid] = install_uuid
        logger.info("[identity] armed agent guid-primary %s → %s", agent_id, install_uuid)