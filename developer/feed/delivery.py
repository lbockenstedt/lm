"""Default-off adapter for a manager-owned, fenced feed publication."""

import logging
from typing import Protocol


_LOG = logging.getLogger(__name__)


class DeliveryUnavailable(Exception):
    """A poll or fenced publication did not complete."""


class FeedPoller(Protocol):
    """Existing trusted relay interface."""

    def poll(self) -> dict:
        """Return a sanitized snapshot or raise on failure."""
        ...


class PublicationManager(Protocol):
    """Trusted manager contract; these operations are not implemented here."""

    def begin_poll(self, environment_id: str) -> object | None:
        """Authorize and allocate an opaque single-flight, generation-bound lease."""
        ...

    def publish_if_current(self, lease: object, snapshot: dict) -> bool:
        """Validate and atomically publish under the lifecycle fence."""
        ...

    def end_poll(self, lease: object) -> None:
        """Release the poll lease, including after failure."""
        ...


def deliver_once(
    environment_id: str,
    *,
    poller: FeedPoller,
    manager: PublicationManager,
    enabled: bool = False,
) -> None:
    """Poll once and ask the trusted manager to publish; disabled by default.

    The manager must authenticate this caller, enforce single-flight polling,
    validate and publish under a cross-process lifecycle fence, and invalidate
    delivery on revocation. This adapter does not provide those guarantees.
    """
    if enabled is not True:
        raise DeliveryUnavailable("Feed delivery unavailable")

    lease = None
    failed = False
    try:
        lease = manager.begin_poll(environment_id)
        if lease is None or lease is False:
            raise DeliveryUnavailable("Feed delivery unavailable")
        snapshot = poller.poll()
        if not isinstance(snapshot, dict):
            raise DeliveryUnavailable("Feed delivery unavailable")
        if manager.publish_if_current(lease, snapshot) is not True:
            raise DeliveryUnavailable("Feed delivery unavailable")
    except Exception:
        # Neither relay exception messages nor snapshot data may reach logs.
        _LOG.warning("Feed delivery failed")
        failed = True
    finally:
        if lease is not None and lease is not False:
            try:
                manager.end_poll(lease)
            except Exception:
                _LOG.warning("Feed delivery lease cleanup failed")
                failed = True
    if failed:
        raise DeliveryUnavailable("Feed delivery unavailable") from None
