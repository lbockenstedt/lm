"""Disabled offline decision binding; not transport or execution authorization."""

from dataclasses import dataclass
import secrets

from developer.authority_channel import BoundGrant, Reservation

from .session_authority import Revocation, SessionAuthority, SessionDenied, SessionUnavailable, StreamDecision


_LIMIT = 1024


class BindingDenied(Exception):
    """The offline binder is disabled, blocked, or cannot bind this decision."""


@dataclass(frozen=True, slots=True)
class TranslatedRevocation:
    """Offline opaque mapping, not a delivery or containment acknowledgment."""

    authority_epoch: str
    controller_epoch: str
    sequence: str
    event_id: str
    session_handle: str
    lease_handles: tuple[str, ...]


class OfflineDecisionBinder:
    """Bind current local decisions once without opening or authorizing streams."""

    def __init__(self, authority: SessionAuthority, controller_epoch: str, *, enabled: bool = False):
        """Create a bounded, single-epoch model with no automatic recovery."""
        if enabled is not True:
            raise BindingDenied("offline decision binding disabled")
        if (
            type(authority) is not SessionAuthority
            or type(controller_epoch) is not str
            or len(controller_epoch) != 64
            or any(c not in "0123456789abcdef" for c in controller_epoch)
        ):
            raise ValueError("invalid offline binding configuration")
        self._authority = authority
        self._authority_epoch, self._revocation_sequence = authority.revocation_position()
        self._controller_epoch = controller_epoch
        self._blocked = False
        self._withdrawn = False
        self._sequences: set[str] = set()
        self._connections: set[str] = set()
        self._sessions: dict[str, str] = {}
        self._leases: dict[str, tuple[str, str]] = {}
        self._handles: set[str] = set()
        self._events: dict[int, tuple[Revocation, TranslatedRevocation]] = {}

    def block(self) -> None:
        """Permanently stop this offline binder without claiming containment."""
        self._blocked = True

    def bind_current(self, decision: StreamDecision, reservation: Reservation) -> BoundGrant:
        """Consume an exact current decision and reservation in one local turn."""
        if self._blocked or self._withdrawn:
            raise BindingDenied("offline decision binding blocked")
        completed = False
        try:
            if type(reservation) is not Reservation or type(decision) is not StreamDecision:
                raise BindingDenied("invalid offline decision binding")
            self._authority.assert_current_decision(decision)
            wall, now = self._authority.clock_snapshot()
            if (
                reservation.controller_epoch != self._controller_epoch
                or decision.authority_epoch != self._authority_epoch
                or reservation.fence != decision.fence
                or reservation.connection_id != decision.connection_id
                or wall >= decision.expires_at
                or not now < reservation.authorization_deadline <= decision.expires_monotonic
                or reservation.sequence in self._sequences
                or reservation.connection_id in self._connections
                or decision.lease_id in self._leases
                or len(self._sequences) >= _LIMIT
            ):
                raise BindingDenied("invalid offline decision binding")
            session_handle = self._sessions.get(decision.session_ref)
            if session_handle is None:
                session_handle = secrets.token_hex(16)
                if session_handle in self._handles:
                    raise BindingDenied("offline handle collision")
                self._handles.add(session_handle)
                self._sessions[decision.session_ref] = session_handle
            lease_handle = secrets.token_hex(16)
            if lease_handle in self._handles:
                raise BindingDenied("offline handle collision")
            grant = BoundGrant(reservation, decision.authority_epoch, session_handle, lease_handle)
            self._handles.add(lease_handle)
            self._sequences.add(reservation.sequence)
            self._connections.add(reservation.connection_id)
            self._leases[decision.lease_id] = (decision.session_ref, lease_handle)
            completed = True
            return grant
        except (BindingDenied, SessionDenied, SessionUnavailable, ValueError):
            raise BindingDenied("offline decision binding unavailable") from None
        finally:
            if not completed:
                self._blocked = True

    def translate_revocation(self, event: Revocation) -> TranslatedRevocation:
        """Translate one authentic local event; never claim it was delivered."""
        if self._blocked:
            raise BindingDenied("offline decision binding blocked")
        completed = False
        try:
            if type(event) is not Revocation or type(event.sequence) is not int:
                raise BindingDenied("invalid offline revocation")
            self._authority.clock_snapshot()
            previous = self._events.get(event.sequence)
            if previous is not None:
                if previous[0] is not event:
                    raise BindingDenied("inconsistent offline revocation")
                completed = True
                return previous[1]
            self._authority.assert_publishing_revocation(event)
            if (
                event.authority_epoch != self._authority_epoch
                or event.sequence != self._revocation_sequence + 1
                or not 1 <= event.sequence <= 2**64 - 1
                or type(event.lease_ids) is not tuple
                or len(event.lease_ids) != len(set(event.lease_ids))
                or len(self._events) >= _LIMIT
            ):
                raise BindingDenied("invalid offline revocation")
            session_handle = self._sessions.get(event.session_ref)
            if session_handle is None:
                raise BindingDenied("unknown offline session")
            lease_handles = []
            for lease_id in event.lease_ids:
                entry = self._leases.get(lease_id)
                if entry is None or entry[0] != event.session_ref:
                    raise BindingDenied("unknown offline lease")
                lease_handles.append(entry[1])
            event_id = secrets.token_hex(16)
            if event_id in self._handles:
                raise BindingDenied("offline handle collision")
            translated = TranslatedRevocation(
                self._authority_epoch, self._controller_epoch, str(event.sequence),
                event_id, session_handle, tuple(lease_handles),
            )
            self._handles.add(event_id)
            self._events[event.sequence] = (event, translated)
            self._revocation_sequence = event.sequence
            self._withdrawn = True
            completed = True
            return translated
        except (BindingDenied, SessionDenied, SessionUnavailable, TypeError, ValueError):
            raise BindingDenied("offline revocation unavailable") from None
        finally:
            if not completed:
                self._blocked = True
