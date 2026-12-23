"""Request-bound control-channel monitors, independent of RPC reconciliation."""

import logging
import select
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Event, RLock, Thread

logger = logging.getLogger("DeveloperSandbox")


@dataclass
class Lease:
    """Bind a specific control socket and TCP object, never just a reusable FD."""

    connection_id: str
    control: socket.socket
    stream: socket.socket
    revoke: Callable[[], bool]
    expires: float
    cancelled: Event = field(default_factory=Event)
    thread: Thread | None = None


class LeaseMonitor:
    """Watch at most the controller's bounded live stream count independently."""

    def __init__(self):
        """Initialize a private registry without starting idle worker threads."""
        self._leases: dict[str, Lease] = {}
        self._lock = RLock()

    def register(self, connection_id: str, control: socket.socket, stream: socket.socket,
                 revoke: Callable[[], bool], expires: float) -> None:
        """Register before sendmsg so lost response/unknown ID can be reclaimed."""
        control.set_inheritable(False)
        stream.set_inheritable(False)
        lease = Lease(connection_id, control, stream, revoke, expires)
        with self._lock:
            if connection_id in self._leases:
                raise ValueError("duplicate control-channel lease")
            self._leases[connection_id] = lease
        lease.thread = Thread(target=self._watch, args=(lease,), daemon=True,
                              name="sandbox-stream-lease")
        try:
            lease.thread.start()
        except RuntimeError:
            with self._lock:
                del self._leases[connection_id]
            self._close_control(control)
            raise

    @staticmethod
    def _close_control(control: socket.socket) -> None:
        """Signal receiver EOF and release the exact socket object."""
        try:
            control.shutdown(socket.SHUT_RDWR)
        except OSError as exc:
            logger.warning("Sandbox control shutdown unsuccessful: errno=%s", exc.errno)
        finally:
            try:
                control.close()
            except OSError as exc:
                logger.error("Sandbox control close incomplete: errno=%s", exc.errno)

    def _watch(self, lease: Lease) -> None:
        """Revoke on EOF, junk, errors or deadline; retry incomplete containment."""
        disconnected = False
        try:
            while not lease.cancelled.is_set():
                remaining = lease.expires - time.monotonic()
                if not disconnected and remaining > 0:
                    try:
                        readable, _writable, errors = select.select(
                            [lease.control], [], [lease.control], min(remaining, 0.1))
                        if not readable and not errors:
                            continue
                    except (OSError, ValueError):
                        pass  # Closed control channel is a revocation event.
                # Any post-request bytes are invalid: there is no receipt ACK.
                disconnected = True
                self._close_control(lease.control)
                try:
                    if lease.revoke():
                        break
                except (OSError, RuntimeError):
                    logger.error("Sandbox lease containment incomplete; retrying")
                lease.cancelled.wait(0.1)
        finally:
            self._close_control(lease.control)
            with self._lock:
                if self._leases.get(lease.connection_id) is lease:
                    del self._leases[lease.connection_id]

    def cancel(self, connection_id: str, stream: socket.socket) -> None:
        """Cancel only the lease bound to this TCP object after successful revocation."""
        with self._lock:
            lease = self._leases.get(connection_id)
            if lease is None or lease.stream is not stream:
                return
            lease.cancelled.set()
        self._close_control(lease.control)

    def close(self) -> None:
        """Request revocation on service shutdown without promising real-time completion."""
        with self._lock:
            leases = list(self._leases.values())
        for lease in leases:
            self._close_control(lease.control)
        deadline = time.monotonic() + 6
        for lease in leases:
            if lease.thread is not None:
                lease.thread.join(max(0, deadline - time.monotonic()))
                if lease.thread.is_alive():
                    logger.error("Sandbox lease shutdown incomplete; external watchdog required")
