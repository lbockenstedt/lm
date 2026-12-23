"""Synthetic tests of the unintegrated fenced-delivery adapter."""

import threading

import pytest

from developer.feed.delivery import DeliveryUnavailable, deliver_once


class FakeManager:
    """Model the manager's same-lock publication and revocation requirement."""

    def __init__(self):
        self.lock = threading.Lock()
        self.generation = 1
        self.enabled = True
        self.inflight = False
        self.value = None

    def begin_poll(self, environment_id):
        with self.lock:
            if not self.enabled or self.inflight:
                return None
            self.inflight = True
            return (environment_id, self.generation)

    def publish_if_current(self, lease, snapshot):
        with self.lock:
            if not self.enabled or lease[1] != self.generation:
                return False
            self.value = snapshot
            return True

    def end_poll(self, lease):
        with self.lock:
            self.inflight = False

    def revoke(self):
        with self.lock:
            self.enabled = False
            self.generation += 1
            self.value = None


class FakePoller:
    """Return a fixed synthetic test snapshot."""

    def poll(self):
        return {"spokes": {}}


def test_default_off_never_invokes_manager_or_poller():
    """Absent explicit enablement, no source operation is attempted."""
    class Forbidden:
        def __getattr__(self, _name):
            pytest.fail("disabled delivery touched a dependency")

    with pytest.raises(DeliveryUnavailable):
        deliver_once("environment", poller=Forbidden(), manager=Forbidden())


def test_delivery_uses_manager_publication():
    """A successful synthetic poll is passed to the manager."""
    manager = FakeManager()
    deliver_once("environment", poller=FakePoller(), manager=manager, enabled=True)
    assert manager.value == {"spokes": {}}
    assert manager.inflight is False


def test_revocation_during_poll_rejects_late_publication():
    """The modeled manager invalidates delivery while poll holds no lock."""
    manager = FakeManager()
    entered = threading.Event()
    resume = threading.Event()
    failures = []

    class BlockingPoller:
        def poll(self):
            entered.set()
            assert resume.wait(2)
            return {"spokes": {}}

    def run():
        try:
            deliver_once("environment", poller=BlockingPoller(), manager=manager, enabled=True)
        except DeliveryUnavailable:
            failures.append(True)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert entered.wait(2)
        manager.revoke()
    finally:
        resume.set()
        worker.join(2)
    assert not worker.is_alive()
    assert failures == [True]
    assert manager.value is None
    assert manager.inflight is False


def test_poller_exception_does_not_expose_message_or_publish(caplog):
    """Errors are generic and lease cleanup still happens."""
    manager = FakeManager()

    class FailingPoller:
        def poll(self):
            raise RuntimeError("sensitive-example")

    with pytest.raises(DeliveryUnavailable, match="Feed delivery unavailable") as exc:
        deliver_once("environment", poller=FailingPoller(), manager=manager, enabled=True)
    assert "sensitive-example" not in str(exc.value)
    assert "sensitive-example" not in caplog.text
    assert manager.value is None
    assert manager.inflight is False


def test_manager_denial_does_not_poll():
    """A denied authorization never invokes the source."""
    manager = FakeManager()
    manager.revoke()

    class ForbiddenPoller:
        def poll(self):
            pytest.fail("denied delivery touched the source")

    with pytest.raises(DeliveryUnavailable):
        deliver_once("environment", poller=ForbiddenPoller(), manager=manager, enabled=True)


def test_single_flight_and_generation_replacement():
    """The modeled manager denies parallel polls and rejects old generations."""
    manager = FakeManager()
    entered = threading.Event()
    resume = threading.Event()
    failures = []

    class BlockingPoller:
        def poll(self):
            entered.set()
            assert resume.wait(2)
            return {"spokes": {}}

    def run():
        try:
            deliver_once("environment", poller=BlockingPoller(), manager=manager, enabled=True)
        except DeliveryUnavailable:
            failures.append(True)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert entered.wait(2)
        with pytest.raises(DeliveryUnavailable):
            deliver_once("environment", poller=FakePoller(), manager=manager, enabled=True)
        with manager.lock:
            manager.generation += 1
    finally:
        resume.set()
        worker.join(2)
    assert not worker.is_alive()
    assert failures == [True]
    assert manager.value is None
    assert manager.inflight is False


def test_manager_failure_cannot_report_success(caplog):
    """Manager errors become generic failures, without leaking their content."""
    class FailingManager(FakeManager):
        def publish_if_current(self, lease, snapshot):
            raise RuntimeError("sensitive-example")

    manager = FailingManager()
    with pytest.raises(DeliveryUnavailable):
        deliver_once("environment", poller=FakePoller(), manager=manager, enabled=True)
    assert "sensitive-example" not in caplog.text
    assert manager.inflight is False


def test_cleanup_failure_does_not_report_success(caplog):
    """A cleanup error is reported even if publication already succeeded."""
    class FailingCleanupManager(FakeManager):
        def end_poll(self, lease):
            super().end_poll(lease)
            raise RuntimeError("sensitive-example")

    manager = FailingCleanupManager()
    with pytest.raises(DeliveryUnavailable):
        deliver_once("environment", poller=FakePoller(), manager=manager, enabled=True)
    assert manager.value == {"spokes": {}}
    assert "sensitive-example" not in caplog.text
