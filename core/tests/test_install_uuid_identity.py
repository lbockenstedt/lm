"""Install-UUID identity tracking + clone/rename detection (Phases 1–3).

A stable per-install UUID (``INSTALL_UUID`` in the spoke/agent ``.env``, minted
at FIRST START) lets the hub correlate a cloned+renamed box with its original so
its approval / tenant binding / per-agent config carry over and the rename is
reported as a lifecycle event. Three reconnect scenarios:

| id        | UUID     | result                                   |
|-----------|----------|------------------------------------------|
| new       | same     | ``identity_changed`` + migrate old→new   |
| same      | (n/a)    | ``hostname_changed`` (pinned-id rename) |
| reused    | new      | ``reimaged`` (fresh image, no migration) |
| new       | new      | fresh entity (no event)                  |

Covers ``BaseControlPlane._ensure_install_uuid`` (Phase 1) and
``LabManagerHub._reconcile_spoke_identity`` / ``_migrate_spoke_identity`` for
spokes + the agent counterpart (Phases 2–3). The fake hub mirrors only the
attributes these methods touch, the same pattern ``test_signature_rotation_window``
uses for ``_install_active_connection``.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid as _uuid
from collections import deque

import pytest

# conftest puts core/src on sys.path so `main` / `security.*` / `state.*` import
# flat. control_plane.py uses relative imports (``from ..security.signer``) that
# only resolve when it is imported as ``core.src.messaging.control_plane`` — so
# also put the lm repo root (parent of core/) on sys.path for that one module.
_LM_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _LM_ROOT not in sys.path:
    sys.path.insert(0, _LM_ROOT)

import main  # noqa: E402
from core.src.messaging import control_plane as cp  # noqa: E402
from security.key_manager import KeyManager, ManagedKey  # noqa: E402
from state.manager import StateManager  # noqa: E402


# ── helpers ──────────────────────────────────────────────────────────────────

def _key(kid: str, secret: str) -> ManagedKey:
    return ManagedKey(key_id=kid, secret=secret, created_at=0.0,
                      expires_at=9999999999.0)


def _make_km():
    """KeyManager whose persistence lives in tmp, not core/data."""
    km = KeyManager("keys_identity_test.json", "hub_secret_identity_test.json")
    km.storage_path = os.path.join("/tmp", "lm_keys_identity_test.json")
    km.hub_secret_path = os.path.join("/tmp", "lm_hub_secret_identity_test.json")
    data_dir = os.path.join(os.path.dirname(__file__), "..", "data")
    for name in ("keys_identity_test.json", "hub_secret_identity_test.json"):
        try:
            os.remove(os.path.join(data_dir, name))
        except OSError:
            pass
    return km


class _Heartbeat:
    """Just ``last_seen`` — the only attribute _migrate_*_identity touches."""
    def __init__(self):
        self.last_seen = {}


class _ReconcileHub:
    """Minimal stand-in exposing exactly what _reconcile_*_identity touches.

    Uses a REAL ``StateManager`` (so rename_module/rename_agent/update_module_metadata
    are exercised, not reimplemented) with a clean in-memory system_state and
    redirected on-disk paths, plus a REAL ``KeyManager`` (redirected storage) so
    rename_spoke_keys + get_valid_key are the production code paths.
    """

    def __init__(self, state, km):
        self.state = state
        self.key_manager = km
        self.install_uuid_index = {}
        self.spoke_id_alias = {}                       # B1 guid-primary seam (spoke)
        self.agent_id_alias = {}                       # B2 guid-primary seam (agent)
        self.heartbeat = _Heartbeat()
        self.spoke_event_limit = 100
        self.spoke_events = {}
        self.spoke_module_types = {}
        self.spoke_versions = {}
        self.spoke_telemetry = {}
        self.spoke_recovery = {}
        self.rate_limiters = {}
        self.active_connections = {}
        self.active_connection_key_ids = {}
        self.agent_logs = {}
        self.agent_info = {}
        self._recent_reimages = {}

    # Mirror the real record_spoke_event: per-spoke deque, most-recent-first read.
    def record_spoke_event(self, spoke_id, event, detail=""):
        if not spoke_id:
            return
        buf = self.spoke_events.setdefault(spoke_id, deque(maxlen=self.spoke_event_limit))
        buf.append({"ts": 0.0, "event": event, "detail": detail})

    def get_spoke_events(self, spoke_id, limit=50):
        buf = self.spoke_events.get(spoke_id)
        if not buf:
            return []
        out = list(buf)[-limit:]
        out.reverse()
        return out

    # Delegate the production migrate/reconcile helpers (they call each other via
    # self, so the fake must expose them as bound methods forwarding to the real
    # unbound LabManagerHub methods with `self` = this fake).
    def _primary_key(self, spoke_id):
        return main.LabManagerHub._primary_key(self, spoke_id)

    def _arm_guid_primary(self, spoke_id, install_uuid):
        return main.LabManagerHub._arm_guid_primary(self, spoke_id, install_uuid)

    def _migrate_spoke_identity(self, old_id, new_id, **kw):
        return main.LabManagerHub._migrate_spoke_identity(self, old_id, new_id, **kw)

    def _note_reimage_collision(self, guid):
        return main.LabManagerHub._note_reimage_collision(self, guid)

    def _is_uuid_collision(self, old_id, new_pk):
        return main.LabManagerHub._is_uuid_collision(self, old_id, new_pk)

    def _note_uuid_collision(self, old_id, new_id, install_uuid):
        return main.LabManagerHub._note_uuid_collision(self, old_id, new_id, install_uuid)

    def _agent_primary_key(self, agent_id):
        return main.LabManagerHub._agent_primary_key(self, agent_id)

    def _agent_relay_name(self, agent_id):
        return main.LabManagerHub._agent_relay_name(self, agent_id)

    def _arm_agent_guid_primary(self, agent_id, install_uuid, parent_spoke_id=None):
        return main.LabManagerHub._arm_agent_guid_primary(
            self, agent_id, install_uuid, parent_spoke_id)

    def _reconcile_agent_identity(self, new_id, install_uuid, hostname, parent_spoke_id):
        return main.LabManagerHub._reconcile_agent_identity(
            self, new_id, install_uuid, hostname, parent_spoke_id)

    def _migrate_agent_identity(self, old_id, new_id, parent_spoke_id):
        return main.LabManagerHub._migrate_agent_identity(
            self, old_id, new_id, parent_spoke_id)


def _fresh_state(tmp_path):
    """A real StateManager with a clean system_state + redirected disk paths."""
    s = StateManager()
    # Redirect disk paths so save_state() never touches real /var/lib/lm state.
    s.system_path = str(tmp_path / "system.json")
    s.tenants_path = str(tmp_path / "tenants.json")
    # Replace whatever loaded from disk with a pristine default-shape state.
    s.system_state = {
        "approved_modules": {},
        "known_modules": [],
        "module_names": {},
        "module_metadata": {},
        "agent_config": {},
        "agent_display_names": {},
    }
    return s


def _events_of(hub, sid, kind):
    return [e for e in hub.get_spoke_events(sid) if e["event"] == kind]


def reconcile(hub, new_id, install_uuid, hostname, **kw):
    return main.LabManagerHub._reconcile_spoke_identity(hub, new_id, install_uuid, hostname, **kw)


def test_scoped_dpa_blocks_identity_migration_and_preserves_alias(tmp_path):
    """A guid arm cannot hide existing or pending shared DPA ownership."""
    import console_dpa_guard
    hub = _ReconcileHub(_fresh_state(tmp_path), _make_km())
    guard = console_dpa_guard.guard_for(hub)
    guard.remember("console-name", "tenant-a")
    hub._arm_guid_primary("console-name", "console-guid")
    assert "console-name" not in hub.spoke_id_alias
    assert hub._primary_key("console-name") == "console-name"
    assert guard.tenants("console-name") == ["tenant-a"]
    guard.forget("console-name", "tenant-a")
    guard.reserve("console-name", "tenant-a")
    with pytest.raises(ValueError, match="Revoke shared DPA"):
        hub._migrate_spoke_identity("console-name", "console-guid")
    guard.release("console-name", "tenant-a")
    hub._arm_guid_primary("console-name", "console-guid")
    assert hub.spoke_id_alias["console-name"] == "console-guid"


def test_console_return_reservation_blocks_alias_migration(tmp_path):
    """A reserved canonical console cannot be rekeyed through its alias."""
    import console_dpa_guard
    hub = _ReconcileHub(_fresh_state(tmp_path), _make_km())
    hub.spoke_id_alias["console-name"] = "console-guid"
    guard = console_dpa_guard.guard_for(hub)
    guard.reserve_deletion("tenant-a", ["console-guid"])
    with pytest.raises(ValueError, match="Revoke shared DPA"):
        hub._migrate_spoke_identity("console-name", "new-guid")
    guard.release_deletion("tenant-a")


def test_scoped_dpa_console_reconnects_until_ownership_is_revoked(tmp_path):
    """The deferred guid arm must not strand the console needed for recovery."""
    import console_dpa_guard
    hub = _ReconcileHub(_fresh_state(tmp_path), _make_km())
    hub.install_uuid_index["console-guid"] = "console-name"
    guard = console_dpa_guard.guard_for(hub)
    guard.remember("console-name", "tenant-a")
    for _ in range(2):
        reconcile(hub, "console-name", "console-guid", "console-host")
        assert hub._primary_key("console-name") == "console-name"
        assert hub.install_uuid_index["console-guid"] == "console-name"
    guard.forget("console-name", "tenant-a")
    reconcile(hub, "console-name", "console-guid", "console-host")
    assert hub._primary_key("console-name") == "console-guid"


# ── Phase 1: BaseControlPlane._ensure_install_uuid ───────────────────────────

def test_install_uuid_mints_and_persists_on_first_start(tmp_path):
    """First call generates a UUID and writes INSTALL_UUID= to the spoke .env."""
    bc = cp.BaseControlPlane.__new__(cp.BaseControlPlane)
    bc._repo_root = lambda: str(tmp_path)          # .env lives in the repo root
    val = bc._ensure_install_uuid()
    assert val and _uuid.UUID(val)                 # a real UUID4-shaped string
    persisted = (tmp_path / ".env").read_text()
    assert f"INSTALL_UUID={val}" in persisted


def test_install_uuid_reuses_persisted_value_on_second_start(tmp_path):
    """A clone that already has a UUID does NOT mint a new one — it reuses it."""
    (tmp_path / ".env").write_text("INSTALL_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n")
    bc = cp.BaseControlPlane.__new__(cp.BaseControlPlane)
    bc._repo_root = lambda: str(tmp_path)
    assert bc._ensure_install_uuid() == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    # No second line appended.
    assert (tmp_path / ".env").read_text().count("INSTALL_UUID=") == 1


# ── Phase 2: spoke reconcile (4 scenarios) ───────────────────────────────────

def test_same_uuid_new_id_migrates_approval_tenant_and_keys(tmp_path):
    """The headline case: clone+rename keeps approval, no re-onboard needed."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    km.keys["old-spoke"] = _key("k1", "the-secret")          # spoke holds same secret
    hub = _ReconcileHub(state, km)

    # Seed an approved, tenant-bound original under old-spoke.
    state.system_state["approved_modules"]["old-spoke"] = True
    state.system_state["known_modules"].append("old-spoke")
    state.update_module_metadata("old-spoke", {"tenant_id": "tenant-A",
                                               "install_uuid": "UUID-1",
                                               "hostname": "oldhost"})
    hub.install_uuid_index["UUID-1"] = "old-spoke"

    # The cloned box renamed itself → reconnects with a new id, same UUID.
    reconcile(hub, "new-spoke", "UUID-1", "newhost")

    # B1: the clone-rename migrates old-spoke→new-spoke, then the lazy arm
    # relocates new-spoke→UUID-1 (the guid primary key). Approval + tenant
    # binding land on the guid; old + connect names are no longer keyed.
    assert state.system_state["approved_modules"].get("UUID-1") is True
    assert "old-spoke" not in state.system_state["approved_modules"]
    assert "new-spoke" not in state.system_state["approved_modules"]
    assert state.get_spoke_tenant("UUID-1") == "tenant-A"
    # Known-modules list re-keyed in place onto the guid.
    assert "UUID-1" in state.system_state["known_modules"]
    assert "old-spoke" not in state.system_state["known_modules"]
    # Install-UUID index now points at the guid (the new primary key).
    assert hub.install_uuid_index["UUID-1"] == "UUID-1"
    # The connect name aliases to the guid.
    assert hub.spoke_id_alias["new-spoke"] == "UUID-1"
    # CRITICAL: key material re-keyed so the guid-keyed spoke authenticates
    # seamlessly; neither the old nor the connect name has a key.
    assert km.get_valid_key("UUID-1", "the-secret") == "k1"
    assert km.get_valid_key("new-spoke", "the-secret") is None
    assert km.get_valid_key("old-spoke", "the-secret") is None
    # identity_changed lifecycle events: the old timeline is carried onto the
    # guid by the migration + arm, so BOTH events ("was old…" + "migrated
    # from old…") end up on the guid timeline the banner API reads (the
    # banner resolves the connect name → guid via _primary_key).
    changed = _events_of(hub, "UUID-1", "identity_changed")
    assert len(changed) == 2
    assert _events_of(hub, "old-spoke", "identity_changed") == []   # moved to guid
    # Hostname persisted on the guid.
    assert state.system_state["module_metadata"]["UUID-1"]["hostname"] == "newhost"


def test_same_id_new_hostname_emits_hostname_changed(tmp_path):
    """Pinned-id rename: id frozen, OS host renamed → hostname_changed only."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    state.update_module_metadata("pinned-spoke", {"install_uuid": "UUID-2",
                                                  "hostname": "oldhost"})
    hub.install_uuid_index["UUID-2"] = "pinned-spoke"

    reconcile(hub, "pinned-spoke", "UUID-2", "newhost")

    # B1: the arm relocates pinned-spoke→UUID-2, so the hostname_changed event
    # lands on the guid timeline (banner resolves name→guid).
    assert _events_of(hub, "UUID-2", "hostname_changed")
    assert not _events_of(hub, "pinned-spoke", "identity_changed")
    # No clone-rename migration occurred (id unchanged): no new id appeared.
    assert set(state.system_state["approved_modules"]) == set()
    # Index now points at the guid (the arm repointed it).
    assert hub.install_uuid_index["UUID-2"] == "UUID-2"
    assert hub.spoke_id_alias["pinned-spoke"] == "UUID-2"


def test_new_uuid_reusing_known_id_emits_reimaged(tmp_path):
    """prep-for-imaging wiped the UUID; the box reuses its id with a fresh UUID."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    state.update_module_metadata("spoke-1", {"install_uuid": "OLD-UUID",
                                            "hostname": "host"})
    hub.install_uuid_index["OLD-UUID"] = "spoke-1"

    reconcile(hub, "spoke-1", "NEW-UUID", "host")

    # B1: arm relocates spoke-1→NEW-UUID, so the reimaged event lands on the guid.
    assert _events_of(hub, "NEW-UUID", "reimaged")
    assert not _events_of(hub, "NEW-UUID", "identity_changed")
    # Index now owned by the new image (pointing at the guid); old UUID evicted.
    assert hub.install_uuid_index.get("NEW-UUID") == "NEW-UUID"
    assert "OLD-UUID" not in hub.install_uuid_index
    assert hub.spoke_id_alias["spoke-1"] == "NEW-UUID"


def test_fresh_uuid_unknown_id_emits_no_event(tmp_path):
    """A brand-new box (new UUID, unknown id) is just registered, no rename event."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())

    reconcile(hub, "brand-new", "UUID-X", "host-x")

    assert hub.spoke_events == {}                 # no lifecycle events at all
    # B1: arm relocated brand-new→UUID-X; index + metadata now guid-keyed.
    assert hub.install_uuid_index["UUID-X"] == "UUID-X"
    assert hub.spoke_id_alias["brand-new"] == "UUID-X"
    assert state.system_state["module_metadata"]["UUID-X"]["install_uuid"] == "UUID-X"


def test_empty_install_uuid_records_hostname_only(tmp_path):
    """An unwritable .env (no UUID) degrades to plain id tracking — no correlation."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    reconcile(hub, "noid-spoke", "", "host")
    assert hub.install_uuid_index == {}           # nothing indexed without a UUID
    assert state.system_state["module_metadata"]["noid-spoke"]["hostname"] == "host"


def test_fresh_spoke_seeds_display_name_from_hostname(tmp_path):
    """First contact seeds display_name from the DECLARED hostname, not the raw
    id. Without this, update_module_metadata stamps display_name=module_id, so a
    brand-new spoke — and, acutely, a replayed test-feed spoke whose id is its
    SOURCE spoke_id — surfaces an opaque guid ("<tenant>-<UUID>") in the UI
    instead of its real host name."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    reconcile(hub, "6a0a3f9d-source-id", "UUID-FEED", "agent-cs-spoke-simulation")
    # Armed guid-primary → metadata is keyed by the guid and named for the host.
    assert state.get_module_name("UUID-FEED") == "agent-cs-spoke-simulation"


def test_fresh_seed_falls_back_to_id_when_no_hostname(tmp_path):
    """No declared hostname → display_name still defaults to the connect id
    (unchanged behaviour); the seed only applies when a hostname was actually
    sent, so a spoke that declares nothing is unaffected by the fix."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    reconcile(hub, "spoke-nohost", "UUID-NH", "")
    assert state.get_module_name("UUID-NH") == "spoke-nohost"


def test_reconnect_does_not_override_operator_rename(tmp_path):
    """The hostname seed fires only on a brand-new module. A later reconnect must
    NOT clobber a name the operator set — the metadata entry already exists, so
    the seed is skipped."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    reconcile(hub, "spoke-1", "UUID-1", "orig-host")
    pk = hub._primary_key("spoke-1")
    state.set_module_name(pk, "Friendly Name")     # operator rename
    reconcile(hub, "spoke-1", "UUID-1", "orig-host")   # spoke reconnects
    assert state.get_module_name(pk) == "Friendly Name"


# ── Phase 2b: CC2 guard — migration gated on proof of the old id's secret ─────

def _seed_approved_victim(state, km, hub):
    """An approved, tenant-bound spoke 'old-spoke' owning UUID-1 + a secret."""
    km.keys["old-spoke"] = _key("k1", "the-secret")
    state.system_state["approved_modules"]["old-spoke"] = True
    state.system_state["known_modules"].append("old-spoke")
    state.update_module_metadata("old-spoke", {"tenant_id": "tenant-A",
                                               "install_uuid": "UUID-1",
                                               "hostname": "oldhost"})
    hub.install_uuid_index["UUID-1"] = "old-spoke"


def test_proven_rename_migrates(tmp_path):
    """migrate_if=True (caller proved it holds old-spoke's secret) → migrate."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)

    reconcile(hub, "new-spoke", "UUID-1", "newhost", migrate_if=True)

    # B1: proven rename migrates old-spoke→new-spoke, then arms new-spoke→UUID-1.
    assert state.system_state["approved_modules"].get("UUID-1") is True
    assert "old-spoke" not in state.system_state["approved_modules"]
    assert km.get_valid_key("UUID-1", "the-secret") == "k1"
    assert hub.install_uuid_index["UUID-1"] == "UUID-1"
    assert hub.spoke_id_alias["new-spoke"] == "UUID-1"
    assert _events_of(hub, "UUID-1", "identity_changed")


def test_unproven_rename_refuses_migration(tmp_path):
    """CC2: a known install_uuid under a NEW id with NO proof of the old id's
    secret is NOT migrated. The victim keeps its approval/keys/identity; the
    new id is left unapproved and does NOT inherit the uuid (so a reload can't
    drift the index onto it)."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)

    # An attacker (or a keyless reinstall) presents a new id + the victim's UUID
    # but has NOT proven the old id's secret → handle_connection passes
    # migrate_if=False.
    reconcile(hub, "evil-spoke", "UUID-1", "evilhost", migrate_if=False)

    # Victim untouched: still approved, still owns its key + the uuid index entry.
    assert state.system_state["approved_modules"].get("old-spoke") is True
    assert "old-spoke" in state.system_state["known_modules"]
    assert km.get_valid_key("old-spoke", "the-secret") == "k1"
    assert hub.install_uuid_index["UUID-1"] == "old-spoke"
    # Attacker's id did NOT inherit approval or the victim's key.
    assert state.system_state["approved_modules"].get("evil-spoke") is None
    assert km.get_valid_key("evil-spoke", "the-secret") is None
    # The uuid is NOT recorded under the attacker's id.
    assert state.system_state["module_metadata"]["evil-spoke"]["install_uuid"] == ""
    # Refusal is surfaced as a lifecycle event (visible in Setup → diagnostics).
    assert _events_of(hub, "evil-spoke", "identity_rename_unproven")
    assert not _events_of(hub, "clone-spoke", "identity_changed")
    assert not _events_of(hub, "old-spoke", "identity_changed")



def _assert_victim_intact_and_clone_pending(state, km, hub):
    """Common post-conditions for a refused shared-uuid collision: the real
    owner (old-spoke) keeps its approval/key/uuid-index, and the colliding
    clone is held pending with no inherited state and no uuid recorded."""
    # Owner untouched.
    assert state.system_state["approved_modules"].get("old-spoke") is True
    assert "old-spoke" in state.system_state["known_modules"]
    assert km.get_valid_key("old-spoke", "the-secret") == "k1"
    assert hub.install_uuid_index["UUID-1"] == "old-spoke"
    # Clone gets nothing.
    assert state.system_state["approved_modules"].get("clone-spoke") is None
    assert km.get_valid_key("clone-spoke", "the-secret") is None
    assert state.system_state["module_metadata"]["clone-spoke"]["install_uuid"] == ""
    # Collision surfaced on BOTH ids; NO migration event on either.
    assert _events_of(hub, "old-spoke", "install_uuid_collision")
    assert _events_of(hub, "clone-spoke", "install_uuid_collision")
    assert not _events_of(hub, "clone-spoke", "identity_changed")
    assert not _events_of(hub, "old-spoke", "identity_changed")


def test_shared_uuid_live_owner_refuses_migration(tmp_path):
    """The pxmx bug: two Proxmox clones share ONE SMBIOS install_uuid AND the
    cloned golden .env secret, so the CC2 proof passes (migrate_if=True) — but
    the real owner is STILL ONLINE, so this is a collision, not a rename.
    Migrating would steal its approval/tenant/key and flap both boxes. Refuse."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)
    # Owner holds a live connection (keyed by its primary key == its id pre-arm).
    hub.active_connections["old-spoke"] = object()

    reconcile(hub, "clone-spoke", "UUID-1", "clonehost", migrate_if=True)

    _assert_victim_intact_and_clone_pending(state, km, hub)


def test_shared_uuid_recently_seen_owner_refuses_migration(tmp_path):
    """Even with the owner's socket momentarily gone, a last-seen inside the
    concurrency window means it did not retire for a reboot cycle → collision."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)
    state.set_spoke_last_seen("old-spoke", time.time())  # seen just now

    reconcile(hub, "clone-spoke", "UUID-1", "clonehost", migrate_if=True)

    _assert_victim_intact_and_clone_pending(state, km, hub)


def test_shared_uuid_cross_tenant_refuses_migration(tmp_path):
    """A real clone-and-rename never changes tenant. Owner offline + not
    recently seen, but the claiming id is already bound to a DIFFERENT tenant →
    cross-tenant clone claim → refuse (multi-tenant isolation)."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)             # owner in tenant-A, offline
    # The claiming id is pre-bound to a different tenant (e.g. RA vs LRB).
    state.update_module_metadata("clone-spoke", {"tenant_id": "tenant-B"})

    reconcile(hub, "clone-spoke", "UUID-1", "clonehost", migrate_if=True)

    _assert_victim_intact_and_clone_pending(state, km, hub)


def test_offline_owner_still_migrates_a_genuine_rename(tmp_path):
    """Guard must NOT over-block: an owner that is truly retired (no live socket,
    not recently seen, no cross-tenant claim) is a legitimate clone-and-rename
    and STILL migrates — same-tenant, proven secret."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    hub = _ReconcileHub(state, km)
    _seed_approved_victim(state, km, hub)
    # Owner last seen well outside the concurrency window.
    state.set_spoke_last_seen("old-spoke", time.time() - 10_000)

    reconcile(hub, "new-spoke", "UUID-1", "newhost", migrate_if=True)

    assert state.system_state["approved_modules"].get("UUID-1") is True
    assert km.get_valid_key("UUID-1", "the-secret") == "k1"
    assert hub.install_uuid_index["UUID-1"] == "UUID-1"
    assert _events_of(hub, "UUID-1", "identity_changed")
    assert not _events_of(hub, "new-spoke", "install_uuid_collision")



# ── Phase 1: sub-spoke uuid5 guid does not clobber the base ────────────────

def test_sub_spoke_uuid5_guid_does_not_clobber_base(tmp_path):
    """A sub-spoke now carries a per-role guid (uuid5 derived from the base
    agent's install uuid, sent by RoleConnection instead of ""). The guid is
    distinct from the base's uuid4, so the reconciler records it as its OWN
    install_uuid_index entry — it does NOT rename or clobber the base agent.
    (Phase 1: sub-spokes carry a guid; the hub still keys state by spoke_id.)"""
    import uuid as _uuid
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    base_uuid = str(_uuid.uuid4())
    # Base agent approved + indexed by its own uuid4.
    state.system_state["approved_modules"]["agent-1"] = True
    state.system_state["known_modules"].append("agent-1")
    state.update_module_metadata("agent-1", {"install_uuid": base_uuid,
                                             "hostname": "agent-1"})
    hub.install_uuid_index[base_uuid] = "agent-1"

    # Sub-spoke connects with a uuid5 derived from the base uuid (role: network).
    sub_uuid = str(_uuid.uuid5(_uuid.UUID(base_uuid), "role:network"))
    assert sub_uuid != base_uuid                  # uuid5 != base uuid4
    reconcile(hub, "agent-1-network", sub_uuid, "agent-1")

    # Base entry is INTACT (not renamed/clobbered); sub-spoke has its own entry.
    assert hub.install_uuid_index[base_uuid] == "agent-1"
    # B1: sub-spoke armed to its own guid; index points at the guid.
    assert hub.install_uuid_index[sub_uuid] == sub_uuid
    assert hub.spoke_id_alias["agent-1-network"] == sub_uuid
    assert state.system_state["approved_modules"].get("agent-1") is True
    # No identity_changed migration fired on the base (it wasn't renamed).
    assert _events_of(hub, "agent-1", "identity_changed") == []


# ── Phase 3: agent reconcile (relay migration) ───────────────────────────────

def test_agent_same_uuid_new_id_migrates_agent_config(tmp_path):
    """A cloned+renamed Proxmox node keeps its per-agent config."""
    state = _fresh_state(tmp_path)
    km = _make_km()
    km.keys["old-node-agent"] = _key("ka", "ag-secret")
    hub = _ReconcileHub(state, km)

    state.system_state["agent_config"]["old-node-agent"] = {
        "client_simulation": {"enabled": True, "tenant_id": "tenant-A"},
        "install_uuid": "A-UUID",
        "hostname": "oldnode",
    }
    hub.install_uuid_index["A-UUID"] = "old-node-agent"

    reconcile(hub, "new-node-agent", "A-UUID", "newnode",
              is_agent=True, parent_spoke_id="pxmx-spoke-1")

    cfg = state.system_state["agent_config"]
    # B2: the clone-rename migrates old→new-name, then the arm relocates
    # new-name→guid (A-UUID). Net: state converges on the guid.
    assert "A-UUID" in cfg
    assert "new-node-agent" not in cfg and "old-node-agent" not in cfg
    assert cfg["A-UUID"]["client_simulation"]["tenant_id"] == "tenant-A"
    assert hub.install_uuid_index["A-UUID"] == "A-UUID"
    assert hub.agent_id_alias["new-node-agent"] == "A-UUID"
    # Agent key material re-keyed to the guid (the new primary key).
    assert km.get_valid_key("A-UUID", "ag-secret") == "ka"
    assert km.get_valid_key("new-node-agent", "ag-secret") is None
    # identity_changed recorded on the PARENT spoke's timeline (the clone-rename
    # migrate fires it; the silent arm does not).
    assert _events_of(hub, "pxmx-spoke-1", "identity_changed")


# ── Phase 5: prep_for_imaging.sh syntax + behavior ──────────────────────────

PREP_SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "prep_for_imaging.sh")


def test_prep_for_imaging_is_syntactically_valid():
    """bash -n guards against syntax regressions in the imaging-prep script."""
    assert os.path.isfile(PREP_SCRIPT), f"missing {PREP_SCRIPT}"
    r = subprocess.run(["bash", "-n", PREP_SCRIPT], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

# ── Sub-spoke display names ──────────────────────────────────────────────────

def test_role_sub_spokes_get_distinct_display_names(tmp_path):
    """{host}-{role} sub-spokes share the host's hostname; each must keep a
    distinct display name, while the base agent keeps the bare hostname."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    u = {r: str(_uuid.uuid4()) for r in ("base", "console", "cppm")}
    reconcile(hub, "lrb-agent", u["base"], "lrb-agent")
    reconcile(hub, "lrb-agent-console", u["console"], "lrb-agent")
    reconcile(hub, "lrb-agent-cppm", u["cppm"], "lrb-agent")
    names = {pk: m["display_name"] for pk, m in state.system_state["module_metadata"].items()}
    assert sorted(names.values()) == ["lrb-agent", "lrb-agent-console", "lrb-agent-cppm"]
    assert state.system_state["module_names"] == names


def test_legacy_name_without_provenance_follows_host_rename_but_operator_names_stay(tmp_path):
    """A pre-marker name equal to the old hostname (any case) follows a host
    rename; a name the operator set explicitly stays put."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    u = str(_uuid.uuid4())
    reconcile(hub, "lrb-agent-proxy", u, "lrb-agent")
    pk = hub._primary_key("lrb-agent-proxy")
    # Simulate a row persisted before display_name_source was introduced.
    state.system_state["module_metadata"][pk].pop("display_name_source")
    state.update_module_metadata(pk, {"display_name": "LRB-AGENT"})
    reconcile(hub, "lrb-agent-proxy", u, "renamed-host")
    assert state.system_state["module_metadata"][pk]["display_name"] == "renamed-host"
    assert state.system_state["module_metadata"][pk]["display_name_source"] == "auto"
    # An unmarked name unrelated to the old hostname is left alone.
    state.system_state["module_metadata"][pk].pop("display_name_source")
    state.update_module_metadata(pk, {"display_name": "Rack 4 Console"})
    reconcile(hub, "lrb-agent-proxy", u, "renamed-again")
    assert state.system_state["module_metadata"][pk]["display_name"] == "Rack 4 Console"
    # New operator edits are explicitly marked and remain stable too.
    state.set_module_name(pk, "Console Lab")
    reconcile(hub, "lrb-agent-proxy", u, "renamed-third")
    assert state.system_state["module_metadata"][pk]["display_name"] == "Console Lab"


# ── Host rename: hub-derived display names follow the hostname ───────────────

def _name(state, hub, spoke_id):
    """Display name stored for spoke_id (resolved to its primary key)."""
    return state.system_state["module_metadata"][hub._primary_key(spoke_id)]["display_name"]


def test_host_rename_moves_auto_display_names_of_agent_and_role_sub_spoke(tmp_path):
    """Generic agent installed as agent-<host> with an llm role sub-spoke
    (agent-<host>-llm). The sub-spoke gets {host}-{role}, not the parent's
    bare hostname, and after the OS host is renamed both hub-derived names
    follow the new hostname instead of keeping the old one."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    base, sub = str(_uuid.uuid4()), str(_uuid.uuid4())
    reconcile(hub, "agent-mybox", base, "mybox")
    reconcile(hub, "agent-mybox-llm", sub, "mybox", parent_spoke_id="agent-mybox")
    assert _name(state, hub, "agent-mybox") == "mybox"
    assert _name(state, hub, "agent-mybox-llm") == "mybox-llm"
    # The host is renamed; the pinned ids keep the install-time hostname.
    reconcile(hub, "agent-mybox", base, "mybox03")
    reconcile(hub, "agent-mybox-llm", sub, "mybox03", parent_spoke_id="agent-mybox")
    assert _name(state, hub, "agent-mybox") == "mybox03"
    assert _name(state, hub, "agent-mybox-llm") == "mybox03-llm"
    # module_names (read by get_module_name consumers) is kept in step.
    assert state.system_state["module_names"][base] == "mybox03"
    assert state.system_state["module_names"][sub] == "mybox03-llm"
    assert _events_of(hub, base, "hostname_changed")


def test_host_rename_keeps_operator_display_names(tmp_path):
    """An operator rename is never overwritten by a host rename."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    base, sub = str(_uuid.uuid4()), str(_uuid.uuid4())
    reconcile(hub, "agent-mybox", base, "mybox")
    reconcile(hub, "agent-mybox-llm", sub, "mybox", parent_spoke_id="agent-mybox")
    state.set_module_name(base, "GPU Box")
    state.set_module_name(sub, "GPU Box LLM")
    reconcile(hub, "agent-mybox", base, "mybox03")
    reconcile(hub, "agent-mybox-llm", sub, "mybox03", parent_spoke_id="agent-mybox")
    assert _name(state, hub, "agent-mybox") == "GPU Box"
    assert _name(state, hub, "agent-mybox-llm") == "GPU Box LLM"


def test_host_rename_keeps_operator_names_that_match_auto_names(tmp_path):
    """An operator can pin the current hostname as a display name."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    base, sub = str(_uuid.uuid4()), str(_uuid.uuid4())
    reconcile(hub, "agent-mybox", base, "mybox")
    reconcile(hub, "agent-mybox-llm", sub, "mybox", parent_spoke_id="agent-mybox")
    state.set_module_name(base, "mybox")
    state.set_module_name(sub, "mybox-llm")

    reconcile(hub, "agent-mybox", base, "mybox03")
    reconcile(hub, "agent-mybox-llm", sub, "mybox03", parent_spoke_id="agent-mybox")

    assert _name(state, hub, "agent-mybox") == "mybox"
    assert _name(state, hub, "agent-mybox-llm") == "mybox-llm"


def test_pinned_agent_id_suffix_is_not_treated_as_an_auto_name(tmp_path):
    """A pinned --id suffix can be an operator label, not a hostname."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    install_uuid = str(_uuid.uuid4())
    reconcile(hub, "agent-lab", install_uuid, "node1")
    state.set_module_name(hub._primary_key("agent-lab"), "lab")

    reconcile(hub, "agent-lab", install_uuid, "node1")
    reconcile(hub, "agent-lab", install_uuid, "node2")

    assert _name(state, hub, "agent-lab") == "lab"


def test_legacy_agent_id_name_is_preserved_when_old_hostname_is_unknown(tmp_path):
    """Without hostname provenance, an agent-id suffix may be operator-owned."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    base, sub = str(_uuid.uuid4()), str(_uuid.uuid4())
    reconcile(hub, "agent-mybox", base, "mybox")
    reconcile(hub, "agent-mybox-llm", sub, "mybox")
    state.update_module_metadata(base, {"display_name": "mybox", "hostname": "mybox03"})
    state.update_module_metadata(sub, {"display_name": "mybox", "hostname": "mybox03",
                                       "parent_name": "agent-mybox", "role_name": "llm"})
    reconcile(hub, "agent-mybox", base, "mybox03")
    reconcile(hub, "agent-mybox-llm", sub, "mybox03")
    assert _name(state, hub, "agent-mybox") == "mybox"
    assert _name(state, hub, "agent-mybox-llm") == "mybox"


def test_agent_host_rename_moves_auto_display_name_only(tmp_path):
    """Relayed pxmx agent: a display_name that is just the old hostname (the
    unpinned agent id) follows a clone-and-rename; an operator name stays."""
    state = _fresh_state(tmp_path)
    hub = _ReconcileHub(state, _make_km())
    ac = state.system_state["agent_config"]
    ac["node1"] = {"display_name": "node1", "display_name_source": "auto",
                   "hostname": "node1", "install_uuid": "AU-1"}
    ac["node7"] = {"display_name": "Rack 4 PVE", "display_name_source": "operator",
                   "hostname": "node7", "install_uuid": "AU-7"}
    ac["node9"] = {"display_name": "node9", "display_name_source": "operator",
                   "hostname": "node9", "install_uuid": "AU-9"}
    hub.install_uuid_index.update({"AU-1": "node1", "AU-7": "node7"})
    hub.install_uuid_index["AU-9"] = "node9"
    reconcile(hub, "node2", "AU-1", "node2", is_agent=True, parent_spoke_id="pxmx-1")
    reconcile(hub, "node8", "AU-7", "node8", is_agent=True, parent_spoke_id="pxmx-1")
    reconcile(hub, "node10", "AU-9", "node10", is_agent=True, parent_spoke_id="pxmx-1")
    assert ac["AU-1"]["display_name"] == "node2"
    assert ac["AU-7"]["display_name"] == "Rack 4 PVE"
    assert ac["AU-9"]["display_name"] == "node9"
