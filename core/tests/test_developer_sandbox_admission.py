"""Synthetic v4 epoch/admission failures, without real workers or authority grants."""

import json
import os
import socket
import struct
import time
from dataclasses import replace
from threading import Event, Thread, current_thread
from types import SimpleNamespace

import pytest

from developer.sandbox import admission, peer_identity
from developer.sandbox.admission import Fence, OfflineAdmission, Ticket, sequence_number
from developer.sandbox.controller import SandboxError


class SyntheticPeer:
    """Private fixture only; does not establish Linux process/authentication evidence."""

    def __init__(self, process=None):
        """Allocate independent process/control failure signals."""
        self.process = process or SimpleNamespace(alive=True)
        self.failed = Event()
        self.closed = False

    def process_alive(self):
        """Model original-process death, distinct from channel death."""
        return self.process.alive and not self.closed

    def same_process(self, other):
        """Compare fixture identities, not numeric PIDs."""
        return self.process_alive() and other.process_alive() and self.process is other.process

    def assert_live(self):
        """Fail on death, EOF, or junk."""
        if not self.process_alive() or self.failed.is_set():
            raise SandboxError("synthetic peer lost")

    def wait_failure(self, timeout):
        """Provide independently observable failure without busy waiting."""
        return not self.process_alive() or self.failed.wait(timeout)

    def close_control(self):
        """Model control disposal without killing the original process."""
        self.failed.set()

    def close(self):
        """Release only the fixture's references."""
        self.close_control()
        self.closed = True


class SyntheticBackend:
    """Explicit fake callbacks; never an approved authority or containment adapter."""

    def __init__(self, directory):
        """Keep exact ticket resources and controllable failures."""
        self.directory = directory
        self.fences = {Fence("a" * 32, "b" * 32, 1)}
        self.resources = set()
        self.withdrawn = Event()
        self.failure = None
        self.revoked = False
        self.authority_epochs = []
        self.recovery_states = []

    def recover(self):
        """Require blocked persistence before simulated crash recovery."""
        self.recovery_states.append(json.loads((self.directory / "admission-v4.json").read_text())["state"])
        self.resources.clear()

    def withdraw(self, tickets):
        """Only remove full immutable creation identities; preserve failures."""
        if self.failure:
            raise SandboxError("synthetic containment incomplete")
        self.resources.difference_update(tickets)
        self.withdrawn.set()

    def authority_ready(self, epoch):
        """Model exact pending-epoch installation and current revoked state."""
        record = json.loads((self.directory / "admission-v4.json").read_text())
        assert record["state"] == "pending"
        assert record["controller_epoch"] == epoch
        if self.revoked:
            raise SandboxError("synthetic authority revoked")
        self.authority_epochs.append(epoch)


def create(directory, backend):
    """Instantiate explicitly enabled offline state only."""
    return OfflineAdmission(directory, recover=backend.recover, withdraw=backend.withdraw,
                            authority_ready=backend.authority_ready,
                            fence_current=lambda fence: fence in backend.fences, enabled=True)


@pytest.fixture
def setup(tmp_path):
    """Own an isolated store and close all task-owned watcher/peer resources."""
    directory = tmp_path / "prototype"
    directory.mkdir(mode=0o700)
    backend = SyntheticBackend(directory)
    core = create(directory, backend)
    owner = SyntheticPeer()
    epoch = core.claim(owner)
    core.activate(owner, epoch)
    yield core, backend, owner, epoch
    backend.failure = None
    core.close()


def ticket(epoch, sequence="1", identity="c" * 32, deadline=None):
    """Make immutable synthetic reservation metadata."""
    return Ticket(Fence("a" * 32, "b" * 32, 1), epoch, sequence, identity,
                  admission.time.monotonic() + 30 if deadline is None else deadline)


def rpc(owner):
    """Separate request control belonging to the same fixture process."""
    return SyntheticPeer(owner.process)


def wait_for(predicate):
    """Use generous event/state synchronization, not a narrow scheduling threshold."""
    deadline = time.monotonic() + 3
    while not predicate():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@pytest.mark.parametrize("enabled", [False, None, 1, "true"])
def test_disabled_has_no_filesystem_or_callbacks(tmp_path, enabled):
    """Default-off rejection precedes all store/recovery effects."""
    directory = tmp_path / "absent"
    with pytest.raises(SandboxError, match="disabled"):
        OfflineAdmission(directory, recover=None, withdraw=None, authority_ready=None,
                         fence_current=None, enabled=enabled)
    assert not directory.exists()


def test_existing_foreign_state_preserved(tmp_path):
    """Never adopt or mutate the existing v3/shared store."""
    (tmp_path / "original.json").write_bytes(b"existing")
    backend = SyntheticBackend(tmp_path)
    with pytest.raises(SandboxError):
        create(tmp_path, backend)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["original.json"]
    assert (tmp_path / "original.json").read_bytes() == b"existing"


def test_private_directory_and_store_symlink_rejected(tmp_path):
    """Host links and exposed operator state are not prototype state."""
    directory = tmp_path / "private"
    directory.mkdir(mode=0o755)
    backend = SyntheticBackend(directory)
    with pytest.raises(SandboxError):
        create(directory, backend)
    directory.chmod(0o700)
    target = tmp_path / "target"
    target.write_bytes(b"original")
    (directory / "admission-v4.json").symlink_to(target)
    with pytest.raises(SandboxError):
        create(directory, backend)
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize("raw", [b"[]", b"{", b"{}\n{}\n", b'{"schema_version":true}'])
def test_invalid_saved_state_rejected_without_repair(tmp_path, raw):
    """Corrupt prototype state fails closed rather than silently migrating or restoring."""
    path = tmp_path / "admission-v4.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    backend = SyntheticBackend(tmp_path)
    with pytest.raises(SandboxError):
        create(tmp_path, backend)
    assert path.read_bytes() == raw and not backend.recovery_states


def test_linked_state_rejected_without_mutating_target(tmp_path):
    """A hard link cannot turn private prototype persistence into a foreign-file write."""
    target = tmp_path / "target"
    target.write_bytes(b"original")
    directory = tmp_path / "prototype"
    directory.mkdir(mode=0o700)
    os.link(target, directory / "admission-v4.json")
    with pytest.raises(SandboxError):
        create(directory, SyntheticBackend(directory))
    assert target.read_bytes() == b"original"


def test_crash_staging_file_blocks_automatic_adoption(tmp_path):
    """Unknown incomplete files require operator recovery, not broad cleanup or live resume."""
    staging = tmp_path / (".admission-" + "c" * 32)
    staging.write_bytes(b"incomplete")
    with pytest.raises(SandboxError):
        create(tmp_path, SyntheticBackend(tmp_path))
    assert staging.read_bytes() == b"incomplete"


def test_single_controller_lock(setup):
    """Concurrent controller instances cannot reconcile the same store."""
    core, backend, owner, _epoch = setup
    with pytest.raises(SandboxError):
        create(backend.directory, backend)
    assert core.state(owner)["state"] == "active"


@pytest.mark.parametrize("sequence", ["0", "01", "-1", "+1", " 1", "1.0", "1e3",
                                      "", "18446744073709551616", 1, True, None])
def test_canonical_uint64_rejects_coercion(sequence):
    """No aliases, wraparound or JSON-number precision loss."""
    with pytest.raises(SandboxError):
        sequence_number(sequence)


@pytest.mark.parametrize("deadline", [True, False, None, "60", float("nan"),
                                      float("inf"), float("-inf"), 10**500, -1])
def test_invalid_deadline_has_no_consumption(setup, deadline):
    """Bad authorization shapes never burn floors or create resources."""
    core, _backend, owner, epoch = setup
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), replace(ticket(epoch), authorization_deadline=deadline))
    assert core.state(owner)["floors"] == {}


def test_persist_before_effect_and_once_only(setup):
    """A repeated or lost handoff cannot reuse its immutable admission."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    events = []

    def effect():
        """Inspect persisted floor at the simulated effect boundary."""
        saved = json.loads((backend.directory / "admission-v4.json").read_text())
        assert saved["floors"][reservation.fence.key] == "1"
        events.append("sent")

    core.handoff(reservation, effect)
    with pytest.raises(SandboxError):
        core.handoff(reservation, effect)
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), reservation)
    assert events == ["sent"]


def test_continuous_reuse_exceeds_old_lifetime_ceiling(setup):
    """Sequential authorized reservations use bounded floors, not a lifetime ID list."""
    core, _backend, owner, epoch = setup
    for number in range(1, 1101):
        reservation = core.consume(rpc(owner), ticket(epoch, str(number)))
        core.release(owner, reservation)
    assert core.state(owner)["floors"] == {ticket(epoch).fence.key: "1100"}
    assert not core._tickets


def test_out_of_order_and_uncertain_attempts_burn_floor(setup):
    """A higher accepted sequence rejects all delayed lower admissions."""
    core, _backend, owner, epoch = setup
    higher = core.consume(rpc(owner), ticket(epoch, "2"))
    core.release(owner, higher)
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, "1"))
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, "2"))
    assert core.consume(rpc(owner), ticket(epoch, "3")).admission_sequence == "3"


def test_uint64_exhaustion_requires_new_epoch(setup):
    """Never wrap the durable floor."""
    core, _backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch, str(admission.MAX_SEQUENCE)))
    core.release(owner, reservation)
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, str(admission.MAX_SEQUENCE)))


def test_simultaneous_capacity_reuses_slots_not_floors(setup):
    """Bound active reservations independently of lifetime admission count."""
    core, _backend, owner, epoch = setup
    with core._lock:
        reservations = [core.consume(rpc(owner), ticket(epoch, str(number), f"{number:032x}"))
                        for number in range(1, 17)]
        with pytest.raises(SandboxError, match="capacity"):
            core.consume(rpc(owner), ticket(epoch, "17", "f" * 32))
        assert core.state(owner)["floors"][ticket(epoch).fence.key] == "16"
        core.release(owner, reservations[0])
        assert core.consume(rpc(owner), ticket(epoch, "17", "f" * 32))


def test_floor_capacity_cannot_grow_without_new_epoch(setup):
    """A fresh epoch, not eviction of replay evidence, frees bounded fence state."""
    core, backend, owner, epoch = setup
    fences = [Fence(f"{number:032x}", "b" * 32, 1) for number in range(1, 34)]
    backend.fences.update(fences)
    with core._lock:
        for fence in fences[:32]:
            reservation = core.consume(rpc(owner), replace(ticket(epoch), fence=fence))
            core.release(owner, reservation)
        with pytest.raises(SandboxError, match="floor capacity"):
            core.consume(rpc(owner), replace(ticket(epoch), fence=fences[-1]))
        assert len(core.state(owner)["floors"]) == 32
    new_epoch = core.rotate(owner, epoch)
    core.activate(owner, new_epoch)
    assert core.consume(rpc(owner), replace(ticket(new_epoch), fence=fences[-1]))


def test_late_release_and_callback_do_not_close_reused_id(setup):
    """Release/callback identity includes original epoch, sequence and fence."""
    core, backend, owner, epoch = setup
    old = core.consume(rpc(owner), ticket(epoch))
    core.release(owner, old)
    new = core.consume(rpc(owner), ticket(epoch, "2"))
    backend.resources.add(new)
    with pytest.raises(SandboxError):
        core.release(owner, old)
    core._revoke_ticket(old)
    assert new in backend.resources
    assert core._tickets[new.connection_id][0] is new


def test_forged_equal_object_cannot_handoff(setup):
    """Only the controller's actual reservation object reaches an effect."""
    core, _backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    with pytest.raises(SandboxError):
        core.handoff(replace(reservation), lambda: pytest.fail("unexpected effect"))


def test_failed_send_revokes_and_cannot_retry(setup):
    """An uncertain/partial effect is never a reusable success-shaped reservation."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.resources.add(reservation)

    def fail():
        """Model a partial nonblocking handoff failure."""
        raise OSError("synthetic partial send")

    with pytest.raises(SandboxError, match="adapter"):
        core.handoff(reservation, fail)
    assert reservation not in backend.resources
    with pytest.raises(SandboxError):
        core.handoff(reservation, lambda: pytest.fail("unexpected retry"))


def test_revocation_rotates_only_after_withdrawal_and_authority(setup):
    """A new epoch remains pending until exact current authority installation."""
    core, backend, owner, old_epoch = setup
    old = core.consume(rpc(owner), ticket(old_epoch))
    backend.resources.add(old)
    new_epoch = core.rotate(owner, old_epoch)
    assert new_epoch != old_epoch and not backend.resources
    assert core.state(owner)["state"] == "pending"
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(new_epoch))
    backend.revoked = True
    with pytest.raises(SandboxError):
        core.activate(owner, new_epoch)
    assert core.state(owner)["state"] == "pending"
    backend.revoked = False
    core.activate(owner, new_epoch)
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(old_epoch, "2"))
    assert core.consume(rpc(owner), ticket(new_epoch)).controller_epoch == new_epoch


def test_lost_claim_reply_same_process_new_control(setup):
    """Unknown claim outcomes require a fresh epoch, never saved-epoch adoption."""
    core, _backend, owner, epoch = setup
    replacement_owner = rpc(owner)
    new_epoch = core.claim(replacement_owner)
    assert new_epoch != epoch and owner.closed
    assert core.state(replacement_owner)["execution_authorized"] is False


def test_distinct_live_process_cannot_takeover_even_after_eof(setup):
    """Control loss does not license replacing a still-live original process."""
    core, _backend, owner, _epoch = setup
    owner.failed.set()
    wait_for(lambda: core._record["state"] == "blocked")
    with pytest.raises(SandboxError):
        core.claim(SyntheticPeer())
    owner.process.alive = False
    replacement_owner = SyntheticPeer()
    assert core.claim(replacement_owner)


@pytest.mark.parametrize("failure", ["process", "control"])
def test_owner_failure_independently_withdraws_all(setup, failure):
    """No later manager request is necessary for owner revocation."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.resources.add(reservation)
    backend.withdrawn.clear()
    if failure == "process":
        owner.process.alive = False
    else:
        owner.failed.set()
    assert backend.withdrawn.wait(3)
    wait_for(lambda: not backend.resources and core._record["state"] == "blocked")


def test_synchronous_owner_failure_denies_racing_handoff(setup):
    """Safety does not depend on the watcher noticing death first."""
    core, _backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    owner.failed.set()
    with pytest.raises(SandboxError):
        core.handoff(reservation, lambda: pytest.fail("unexpected handoff"))


def test_exact_deadline_independently_reclaims(setup, monkeypatch):
    """Expiry is the original shared-clock deadline, not a renewed receipt timer."""
    core, backend, owner, epoch = setup
    clock = [100.0]
    monkeypatch.setattr(admission, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    reservation = core.consume(rpc(owner), ticket(epoch, deadline=110.0))
    backend.resources.add(reservation)
    backend.withdrawn.clear()
    clock[0] = 110.0
    assert backend.withdrawn.wait(3)
    assert not backend.resources


def test_generation_change_rejects_pending_handoff(setup):
    """A consumed ticket cannot outlive its runtime generation."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.fences.clear()
    with pytest.raises(SandboxError):
        core.handoff(reservation, lambda: pytest.fail("stale generation"))


def test_cleanup_failure_preserves_tickets_and_retries(setup):
    """Incomplete withdrawal blocks admissions while keeping original evidence."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.resources.add(reservation)
    backend.failure = True
    with pytest.raises(SandboxError):
        core.release(owner, reservation)
    assert reservation in backend.resources
    assert core.state(owner)["state"] == "blocked"
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, "2"))
    backend.failure = None
    wait_for(lambda: not backend.resources and not core._tickets)


@pytest.mark.parametrize("phase", [1, 2])
def test_fsync_uncertainty_poisoned_before_effect(setup, monkeypatch, phase):
    """File/directory fsync failures never permit opening/handoff or continued admission."""
    core, backend, owner, epoch = setup
    calls = [0]
    original = os.fsync

    def failing_fsync(descriptor):
        """Inject failure at either durable-write stage."""
        calls[0] += 1
        if calls[0] == phase:
            raise OSError("synthetic fsync failure")
        return original(descriptor)

    with monkeypatch.context() as context:
        context.setattr(os, "fsync", failing_fsync)
        with pytest.raises(SandboxError):
            core.consume(rpc(owner), ticket(epoch))
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, "2"))
    assert not backend.resources and not core._tickets


def test_active_saved_state_never_restored(setup):
    """Restart first blocks and recovers, then requires a fresh owner/authority epoch."""
    core, backend, _owner, epoch = setup
    saved = (backend.directory / "admission-v4.json").read_bytes()
    core.close()
    (backend.directory / "admission-v4.json").write_bytes(saved)
    restarted = create(backend.directory, backend)
    try:
        replacement_owner = SyntheticPeer()
        new_epoch = restarted.claim(replacement_owner)
        assert new_epoch != epoch
        assert backend.recovery_states == ["blocked", "blocked"]
        with pytest.raises(SandboxError):
            restarted.consume(rpc(replacement_owner), ticket(epoch))
        assert restarted.state(replacement_owner)["state"] == "pending"
    finally:
        restarted.close()


def test_handoff_and_rotation_linearize(setup):
    """Concurrent rotation cannot cross the trusted effect's critical section."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    entered, finish, rotated = Event(), Event(), Event()
    errors = []

    def effect():
        """Deliberately pause a test effect to expose ordering, not production behavior."""
        entered.set()
        assert finish.wait(3)
        backend.resources.add(reservation)

    def handoff():
        """Collect thread failures as test evidence."""
        try:
            core.handoff(reservation, effect)
        except (SandboxError, OSError, AssertionError) as exc:
            errors.append(exc)

    def rotate():
        """Rotate after the simulated effect starts."""
        try:
            core.rotate(owner, epoch)
            rotated.set()
        except (SandboxError, OSError, AssertionError) as exc:
            errors.append(exc)

    sender = Thread(target=handoff)
    rotation = Thread(target=rotate)
    sender.start()
    assert entered.wait(3)
    rotation.start()
    finish.set()
    sender.join(3)
    rotation.join(3)
    assert not sender.is_alive() and not rotation.is_alive()
    if errors:
        assert all(isinstance(error, SandboxError) and "callback" in str(error) for error in errors)
        core.rotate(owner, epoch)
        rotated.set()
    assert rotated.is_set() and not backend.resources


def test_close_failure_keeps_exclusive_store_until_retry(setup):
    """Do not report safe shutdown or unlock while resource withdrawal failed."""
    core, backend, _owner, _epoch = setup
    backend.failure = True
    with pytest.raises(SandboxError):
        core.close()
    with pytest.raises(SandboxError):
        create(backend.directory, backend)
    backend.failure = None
    core.close()


def test_authority_callback_cannot_activate_replacement_epoch(setup):
    """Reentrant authority installation cannot rotate beneath outer activation."""
    core, _backend, owner, epoch = setup
    pending = core.rotate(owner, epoch)
    core._authority_ready = lambda value: core.rotate(owner, value)
    with pytest.raises(SandboxError, match="adapter"):
        core.activate(owner, pending)
    assert core.state(owner)["controller_epoch"] == pending
    assert core.state(owner)["state"] == "pending"


def test_same_thread_authority_readonly_reconciliation_allowed(setup):
    """Legitimate authority inspection is not a lifecycle mutation."""
    core, _backend, owner, epoch = setup
    pending = core.rotate(owner, epoch)

    def inspect(value):
        """Inspect the exact pending epoch without changing it."""
        assert core.state(owner)["controller_epoch"] == value

    core._authority_ready = inspect
    core.activate(owner, pending)
    assert core.state(owner)["state"] == "active"


@pytest.mark.parametrize("mutation", ["release", "rotate", "close"])
def test_handoff_callback_cannot_mutate_lifecycle(setup, mutation):
    """Reject post-withdrawal effects before any reentrant lifecycle change."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    operations = {
        "release": lambda: core.release(owner, reservation),
        "rotate": lambda: core.rotate(owner, epoch),
        "close": core.close,
    }

    def effect():
        """A forbidden nested mutation must stop the later simulated effect."""
        operations[mutation]()
        backend.resources.add(reservation)

    with pytest.raises(SandboxError):
        core.handoff(reservation, effect)
    assert not backend.resources and reservation.connection_id not in core._tickets


def test_withdrawal_callback_cannot_replace_same_id(setup):
    """Cleanup must not discard a newly created resource under a reused ID."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    original = core._withdraw

    def reentrant(_tickets):
        """Attempt the previously unsafe recursive release/replacement sequence."""
        core.release(owner, reservation)
        core.consume(rpc(owner), ticket(epoch, "2"))

    core._withdraw = reentrant
    with pytest.raises(SandboxError):
        core.release(owner, reservation)
    assert core._tickets[reservation.connection_id][0] is reservation
    assert core._record["state"] == "blocked"
    core._withdraw = original
    wait_for(lambda: not core._tickets)
    assert not backend.resources


@pytest.mark.parametrize("operation", ["rotate", "state"])
def test_callbacks_cannot_dispatch_cross_thread_lifecycle_or_lock_waits(setup, operation):
    """Immediate denial prevents a callback joining a child blocked on its own locks."""
    core, _backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    denied = []

    def child():
        """Collect explicit cross-thread callback denials."""
        try:
            if operation == "rotate":
                core.rotate(owner, epoch)
            else:
                core.state(owner)
        except SandboxError as exc:
            denied.append(str(exc))

    def effect():
        """This join must not deadlock behind the parent callback's lifecycle lock."""
        thread = Thread(target=child)
        thread.start()
        thread.join(3)
        assert not thread.is_alive()

    core.handoff(reservation, effect)
    assert len(denied) == 1 and "callback" in denied[0]


@pytest.mark.parametrize("exception_type", [RuntimeError, ValueError, TypeError])
def test_unexpected_withdrawal_error_does_not_kill_watcher(setup, exception_type):
    """Unknown adapter failures remain denied/retryable, with no secret-shaped logs."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.resources.add(reservation)
    original = core._withdraw
    failed = Event()

    def unexpected(_tickets):
        """Model an integration callback defect rather than a declared host error."""
        failed.set()
        raise exception_type("synthetic private exception detail")

    core._withdraw = unexpected
    core._tickets[reservation.connection_id][1].failed.set()
    assert failed.wait(3)
    wait_for(lambda: core._record["state"] == "blocked")
    assert core._supervisor.is_alive() and reservation in backend.resources
    core._withdraw = original
    wait_for(lambda: not backend.resources and not core._tickets)


def test_fence_adapter_failure_denies_and_withdraws(setup):
    """A failed current-generation lookup cannot merely log and keep admitting."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    backend.resources.add(reservation)
    original = core._fence_current

    def fail(_fence):
        """Model an unexpected private registry failure."""
        raise RuntimeError("synthetic registry failure")

    core._fence_current = fail
    wait_for(lambda: core._record["state"] == "blocked" and not backend.resources)
    assert core._supervisor.is_alive()
    core._fence_current = original


@pytest.mark.parametrize("with_ticket", [False, True])
def test_failed_close_independently_finishes_full_shutdown(setup, with_ticket):
    """Failed close retains retry supervision even with no reservation records."""
    core, backend, owner, epoch = setup
    if with_ticket:
        reservation = core.consume(rpc(owner), ticket(epoch))
        backend.resources.add(reservation)
    backend.failure = True
    with pytest.raises(SandboxError):
        core.close()
    assert core._supervisor.is_alive()
    backend.failure = None
    wait_for(lambda: core._dirfd < 0 and not backend.resources)
    core._supervisor.join(3)
    assert not core._supervisor.is_alive()


def test_authority_cannot_supply_truthy_completion_receipt(setup):
    """No success-shaped private callback return can activate an epoch."""
    core, _backend, owner, epoch = setup
    pending = core.rotate(owner, epoch)
    core._authority_ready = lambda _epoch: True
    with pytest.raises(SandboxError):
        core.activate(owner, pending)
    assert core.state(owner)["state"] == "pending"


def test_failed_handoff_latches_cancel_before_busy_cleanup(setup, monkeypatch):
    """A paused watcher callback cannot hide cancellation of a partial effect."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    snapshot, effect_started, inside_callback, release_callback = Event(), Event(), Event(), Event()
    original_boolean = core._boolean
    original_wait = owner.wait_failure
    errors = []

    def paused_wait(timeout):
        """Simulate a delayed kernel/private peer check, never production behavior."""
        inside_callback.set()
        assert release_callback.wait(3)
        return original_wait(timeout)

    def boolean(callback, *args):
        """Pause outside callback scope so handoff can pass its initial entry guard."""
        if current_thread() is core._supervisor and callback is paused_wait:
            snapshot.set()
            assert effect_started.wait(3)
        return original_boolean(callback, *args)

    monkeypatch.setattr(owner, "wait_failure", paused_wait)
    monkeypatch.setattr(core, "_boolean", boolean)
    assert snapshot.wait(3)

    def effect():
        """Create a partial resource while the other callback remains active."""
        backend.resources.add(reservation)
        effect_started.set()
        assert inside_callback.wait(3)
        raise RuntimeError("synthetic partial handoff")

    def sender():
        """Capture the expected denied handoff without losing test-thread errors."""
        try:
            core.handoff(reservation, effect)
        except (SandboxError, AssertionError) as exc:
            errors.append(exc)

    thread = Thread(target=sender)
    thread.start()
    try:
        thread.join(3)
        assert not thread.is_alive() and errors
        assert core._tickets[reservation.connection_id][2].is_set()
        assert core._failure.is_set()
    finally:
        release_callback.set()
        thread.join(3)
    wait_for(lambda: not backend.resources and not core._tickets)


@pytest.mark.parametrize("fence_exception", [False, True])
def test_transient_fence_failure_survives_busy_block(setup, monkeypatch, fence_exception):
    """Both false and exceptional registry failures remain latched after a later good lookup."""
    core, backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    snapshot, effect_started, finish_effect, fence_failed = Event(), Event(), Event(), Event()
    original_boolean = core._boolean
    original_fence = core._fence_current
    first = [True]
    errors = []

    def transient(fence):
        """Fail only the watcher's first lookup, then return healthy data."""
        if current_thread() is core._supervisor and first[0]:
            first[0] = False
            fence_failed.set()
            if fence_exception:
                raise RuntimeError("synthetic transient registry failure")
            return False
        return original_fence(fence)

    def boolean(callback, *args):
        """Take a snapshot before letting the handoff hold its effect boundary."""
        if current_thread() is core._supervisor and callback is transient and first[0]:
            snapshot.set()
            assert effect_started.wait(3)
        return original_boolean(callback, *args)

    monkeypatch.setattr(core, "_fence_current", transient)
    monkeypatch.setattr(core, "_boolean", boolean)
    assert snapshot.wait(3)

    def effect():
        """Already-started effects are in flight; later failure must still force withdrawal."""
        effect_started.set()
        assert finish_effect.wait(3)
        backend.resources.add(reservation)

    def sender():
        """Capture any unexpected thread failure."""
        try:
            core.handoff(reservation, effect)
        except (SandboxError, AssertionError) as exc:
            errors.append(exc)

    thread = Thread(target=sender)
    thread.start()
    try:
        assert fence_failed.wait(3)
        wait_for(core._failure.is_set)
        with pytest.raises(SandboxError, match="denial latched"):
            core._usable()
    finally:
        finish_effect.set()
        thread.join(3)
    assert not thread.is_alive() and not errors
    wait_for(lambda: core._record["state"] == "blocked" and not backend.resources)


def test_old_failure_event_cannot_block_fresh_epoch(setup):
    """A same-owner delayed callback must be fenced by original event identity too."""
    core, backend, owner, epoch = setup
    old_failure = core._failure
    old_failure.set()
    assert core.state(owner)["state"] == "blocked"
    new_epoch = core.rotate(owner, epoch)
    assert core._failure is not old_failure and old_failure.is_set()
    core.activate(owner, new_epoch)
    reservation = core.consume(rpc(owner), ticket(new_epoch))
    backend.resources.add(reservation)
    old_failure.set()
    core._block(owner, failure=old_failure)
    assert core.state(owner)["state"] == "active"
    assert reservation in backend.resources


def test_latched_denial_permits_authenticated_release_not_effects(setup):
    """Authentication remains available for recovery, but not new admission/activation."""
    core, _backend, owner, epoch = setup
    reservation = core.consume(rpc(owner), ticket(epoch))
    core._failure.set()
    with pytest.raises(SandboxError):
        core.handoff(reservation, lambda: pytest.fail("denied effect"))
    with pytest.raises(SandboxError):
        core.consume(rpc(owner), ticket(epoch, "2"))
    core.release(owner, reservation)
    pending = core.rotate(owner, epoch)
    core._failure.set()
    with pytest.raises(SandboxError):
        core.activate(owner, pending)


def test_nonlinux_identity_fails_without_pid_lookup(monkeypatch):
    """Unsupported host capabilities have no identity fallback."""
    monkeypatch.setattr(peer_identity.sys, "platform", "darwin")
    server, client = socket.socketpair()
    try:
        with pytest.raises(SandboxError, match="Linux"):
            peer_identity.KernelPeer(server, os.geteuid())
        assert peer_identity.probe_local_capabilities()["available"] is False
    finally:
        server.close()
        client.close()


class SyntheticCredentialSocket:
    """recvmsg fixture only; does not claim kernel credential verification on macOS."""

    def __init__(self, frames):
        """Queue explicitly synthetic ancillary records."""
        self.frames = list(frames)
        self.closed = False

    def settimeout(self, _timeout):
        """Accept bounded reader configuration."""

    def recvmsg(self, *_args):
        """Return the next synthetic kernel record."""
        return self.frames.pop(0)

    def fileno(self):
        """Allow idempotent cleanup without any actual socket descriptor."""
        return -1 if self.closed else 0

    def shutdown(self, _how):
        """Model successful fixture shutdown."""

    def close(self):
        """Record fixture channel disposal."""
        self.closed = True


def synthetic_kernel_reader(monkeypatch, frames):
    """Bypass host capture ONLY to exercise deterministic ancillary parsing."""
    monkeypatch.setattr(socket, "SCM_CREDENTIALS", 2, raising=False)
    peer = object.__new__(peer_identity.KernelPeer)
    peer.pidfd = -1
    peer.pid, peer.uid = 123, 456
    peer.control = SyntheticCredentialSocket(frames)
    monkeypatch.setattr(peer, "process_alive", lambda: True)
    return peer


def credentials(pid=123, uid=456):
    """Create synthetic Linux ucred bytes, not authentication evidence."""
    return socket.SOL_SOCKET, 2, struct.pack("3i", pid, uid, 789)


def test_every_fragment_requires_original_writer(monkeypatch):
    """Inherited child writers cannot hide behind connection-time credentials."""
    peer = synthetic_kernel_reader(monkeypatch, [
        (b"first", [credentials()], 0, None),
        (b"last\n", [credentials(pid=124)], 0, None)])
    with pytest.raises(SandboxError, match="writer"):
        peer.read_frame()
    assert peer.control.closed


@pytest.mark.parametrize("ancillary,flags", [
    ([], 0), ([credentials(uid=457)], 0),
    ([credentials(), credentials()], 0),
    ([credentials()], socket.MSG_CTRUNC),
    ([credentials()], socket.MSG_TRUNC),
])
def test_bad_credentials_and_truncation_close_channel(monkeypatch, ancillary, flags):
    """Absent/changed/duplicate/truncated identity is explicit denial."""
    peer = synthetic_kernel_reader(monkeypatch, [(b"request\n", ancillary, flags, None)])
    with pytest.raises(SandboxError):
        peer.read_frame()
    assert peer.control.closed


def test_unexpected_received_rights_closed_before_rejection(monkeypatch):
    """Rejected input does not leak newly received file descriptors."""
    readfd, writefd = os.pipe()
    peer = synthetic_kernel_reader(monkeypatch, [(b"request\n", [
        credentials(), (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", readfd))], 0, None)])
    try:
        with pytest.raises(SandboxError):
            peer.read_frame()
        with pytest.raises(OSError):
            os.fstat(readfd)
    finally:
        os.close(writefd)


@pytest.mark.parametrize("chunk", [b"request\njunk", b"request\nsecond\n", b"x" * 4097])
def test_forbidden_trailing_or_large_request_closes(monkeypatch, chunk):
    """Never buffer hidden post-frame input or oversized requests."""
    frames = [(chunk, [credentials()], 0, None)]
    if b"\n" not in chunk:
        frames.append((b"", [credentials()], 0, None))
    peer = synthetic_kernel_reader(monkeypatch, frames)
    with pytest.raises(SandboxError):
        peer.read_frame()
    assert peer.control.closed


def test_valid_fragmented_credentials(monkeypatch):
    """One frame accepts only consistent original writer identity."""
    peer = synthetic_kernel_reader(monkeypatch, [
        (b"request", [credentials()], 0, None), (b"\n", [credentials()], 0, None)])
    assert peer.read_frame() == b"request\n"
    assert not peer.control.closed
    peer.close()


def test_bad_frame_retains_live_owner_identity_and_denies_takeover(tmp_path, monkeypatch):
    """Simulated pidfds prove ownership retention; this is not a Linux kernel attestation."""
    directory = tmp_path / "prototype"
    directory.mkdir(mode=0o700)
    backend = SyntheticBackend(directory)
    owner = synthetic_kernel_reader(monkeypatch, [(b"bad\n", [credentials(pid=124)], 0, None)])
    candidate = synthetic_kernel_reader(monkeypatch, [])
    owner.pidfd, owner_writer = os.pipe()
    candidate.pidfd, candidate_writer = os.pipe()
    candidate.pid = 124
    monkeypatch.delattr(owner, "process_alive")
    monkeypatch.delattr(candidate, "process_alive")
    monkeypatch.setattr(owner, "wait_failure", lambda _timeout: owner.control.closed)
    monkeypatch.setattr(candidate, "wait_failure", lambda _timeout: candidate.control.closed)
    core = create(directory, backend)
    try:
        core.claim(owner)
        with pytest.raises(SandboxError, match="writer"):
            owner.read_frame()
        assert owner.control.closed and owner.process_alive()
        os.fstat(owner.pidfd)
        wait_for(lambda: core._cleanup_verified)
        with pytest.raises(SandboxError, match="another live process"):
            core.claim(candidate)
    finally:
        core.close()
        candidate.close()
        os.close(owner_writer)
        os.close(candidate_writer)


@pytest.mark.skipif(not os.sys.platform.startswith("linux"), reason="actual Linux peer UAPI required")
def test_actual_local_kernel_peer_capabilities():
    """A local Linux probe does not attest LM-DEV or the sandbox/network boundary."""
    result = peer_identity.probe_local_capabilities()
    if not result["available"]:
        pytest.skip(result["reason"])
    assert result["available"] is True
