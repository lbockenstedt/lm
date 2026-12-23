"""Disabled offline decision binding; not transport or execution authorization."""

import secrets

from developer.authority_channel import BoundGrant, Reservation

from .session_authority import SessionAuthority, SessionDenied, SessionUnavailable, StreamDecision


_LIMIT = 1024


class BindingDenied(Exception):
    """The offline binder is disabled, blocked, or cannot bind this decision."""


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
        self._controller_epoch = controller_epoch
        self._blocked = False
        self._sequences: set[str] = set()
        self._connections: set[str] = set()
        self._sessions: dict[str, str] = {}
        self._leases: set[str] = set()
        self._handles: set[str] = set()

    def block(self) -> None:
        """Permanently stop this offline binder without claiming containment."""
        self._blocked = True

    def bind_current(self, decision: StreamDecision, reservation: Reservation) -> BoundGrant:
        """Consume an exact current decision and reservation in one local turn."""
        if self._blocked:
            raise BindingDenied("offline decision binding blocked")
        completed = False
        try:
            if type(reservation) is not Reservation or type(decision) is not StreamDecision:
                raise BindingDenied("invalid offline decision binding")
            self._authority.assert_current_decision(decision)
            wall, now = self._authority.clock_snapshot()
            if (
                reservation.controller_epoch != self._controller_epoch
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
            self._leases.add(decision.lease_id)
            completed = True
            return grant
        except (BindingDenied, SessionDenied, SessionUnavailable, ValueError):
            raise BindingDenied("offline decision binding unavailable") from None
        finally:
            if not completed:
                self._blocked = True
