"""Synthetic authorization and race tests for the unmounted session authority."""

import asyncio

import pytest

from developer.portal.authorization import VerifiedEntraIdentity
from developer.portal.delegation import DelegationDenied, VerifiedUserAccess
from developer.portal.session_authority import (
    ResourceFence,
    ResourceSnapshot,
    SessionAuthority,
    SessionDenied,
    SessionUnavailable,
)


TENANT = "10000000-0000-0000-0000-000000000001"
USER = "20000000-0000-0000-0000-000000000001"
OTHER = "20000000-0000-0000-0000-000000000002"
DEV = "30000000-0000-0000-0000-000000000001"
ADMIN = "30000000-0000-0000-0000-000000000002"
ENV = "a" * 32
TOKEN = "synthetic-server-token"
FENCE = ResourceFence(ENV, "b" * 32, 3, "policy-1")


class _Clock:
    """Provide deterministic wall and monotonic clocks for synthetic expiry."""

    def __init__(self):
        self.wall = 1000.0
        self.monotonic = 100.0

    def __call__(self):
        return self.wall, self.monotonic

    def advance(self, seconds):
        self.wall += seconds
        self.monotonic += seconds


class _Dependencies:
    """Trusted in-process fakes; no live identity or manager connections."""

    def __init__(self):
        self.clock = _Clock()
        self.groups = frozenset({DEV})
        self.user = USER
        self.token_expiry = 1200
        self.owner = f"{TENANT}:{USER}"
        self.fence = FENCE
        self.events = []
        self.started = None
        self.release = None
        self.failure = None

    async def resolve(self, token):
        assert token == TOKEN
        if self.started is not None:
            self.started.set()
            await self.release.wait()
        if self.failure:
            raise self.failure
        identity = VerifiedEntraIdentity(TENANT, self.user, self.groups)
        return VerifiedUserAccess(identity, self.token_expiry)

    async def resource(self, env_id):
        assert env_id == ENV
        return ResourceSnapshot(self.fence, self.owner)

    def authority(self, notify=None):
        return SessionAuthority(
            resolve_user=self.resolve,
            get_resource=self.resource,
            notify_revocation=self.events.append if notify is None else notify,
            tenant_id=TENANT,
            developer_group_id=DEV,
            admin_group_id=ADMIN,
            max_lease_seconds=20,
            clock=self.clock,
        )


def _run(coro):
    """Exercise each authority entirely within its owning event loop."""
    return asyncio.run(coro)


def test_fresh_owner_and_admin_decisions_are_bound_and_time_limited():
    """Only current verified owner/admin sessions obtain bounded decisions."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        first = await authority.authorize(ref, FENCE, "d" * 32)
        assert first.actor == f"{TENANT}:{USER}"
        assert first.permission == "connect" and first.audience == "private-manager"
        assert first.fence == FENCE and first.connection_id == "d" * 32
        assert first.expires_at == 1020 and first.expires_monotonic == 120
        assert TOKEN not in repr(first) and ref not in repr(first)
        with pytest.raises(SessionDenied, match="already registered"):
            await authority.authorize(ref, FENCE, "d" * 32)
        deps.owner = f"{TENANT}:{OTHER}"
        with pytest.raises(SessionDenied, match="not authorized"):
            await authority.authorize(ref, FENCE, "e" * 32)
        deps.groups = frozenset({DEV, ADMIN})
        second = await authority.authorize(ref, FENCE, "e" * 32)
        assert second.actor == first.actor
        assert second.session_epoch == first.session_epoch
        assert second.authority_epoch == first.authority_epoch

    _run(exercise())


def test_renewal_refreshes_membership_and_never_renews_expired_lease():
    """Renewal rechecks membership and cannot revive an expired decision."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        first = await authority.authorize(ref, FENCE, "d" * 32)
        deps.clock.advance(10)
        refreshed = await authority.renew(ref, first.lease_id)
        assert refreshed.lease_id == first.lease_id
        assert refreshed.expires_monotonic == 130
        deps.clock.advance(20)
        with pytest.raises(SessionDenied):
            await authority.renew(ref, first.lease_id)
        assert deps.events[-1].reason == "lease_expired"
        with pytest.raises(SessionDenied):
            await authority.authorize(ref, FENCE, "e" * 32)

    _run(exercise())


@pytest.mark.parametrize("failure", [DelegationDenied("synthetic"), RuntimeError("synthetic-secret")])
def test_group_denial_or_outage_revokes_existing_session_and_leases(failure):
    """A failed current identity check invalidates state before notification."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.failure = failure
        with pytest.raises((SessionDenied, SessionUnavailable)) as error:
            await authority.renew(ref, lease.lease_id)
        assert "synthetic" not in str(error.value)
        assert deps.events[-1].lease_ids == (lease.lease_id,)
        with pytest.raises(SessionDenied):
            await authority.authorize(ref, FENCE, "e" * 32)

    _run(exercise())


def test_late_identity_result_cannot_revive_logged_out_session():
    """Logout wins over an in-flight Graph response and removes existing leases."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(authority.renew(ref, lease.lease_id))
        await deps.started.wait()
        authority.revoke_session(ref)
        deps.release.set()
        with pytest.raises(SessionDenied):
            await pending
        assert deps.events[-1].reason == "logout"
        assert deps.events[-1].lease_ids == (lease.lease_id,)
        assert ref not in authority._sessions

    _run(exercise())


def test_cancelled_refresh_invalidates_existing_lease():
    """Cancellation during live verification is fail-closed."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(authority.renew(ref, lease.lease_id))
        await deps.started.wait()
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert deps.events[-1].reason == "authorization_cancelled"
        assert deps.events[-1].lease_ids == (lease.lease_id,)

    _run(exercise())


def test_identity_change_and_generation_change_revoke_existing_lease():
    """A late new actor or changed manager fence invalidates the session."""
    async def exercise(identity_change):
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        if identity_change:
            deps.user = OTHER
        else:
            deps.fence = ResourceFence(ENV, "c" * 32, 4, "policy-2")
        with pytest.raises(SessionDenied):
            await authority.renew(ref, lease.lease_id)
        assert deps.events[-1].lease_ids == (lease.lease_id,)

    _run(exercise(True))
    _run(exercise(False))


def test_owner_policy_change_revokes_existing_lease():
    """Losing owner/admin permission cannot renew a previously issued lease."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.owner = f"{TENANT}:{OTHER}"
        with pytest.raises(SessionDenied):
            await authority.renew(ref, lease.lease_id)
        assert deps.events[-1].reason == "policy_denied"
        assert deps.events[-1].lease_ids == (lease.lease_id,)

    _run(exercise())


def test_expiry_during_live_lookup_cannot_issue_or_renew():
    """A lease expiring during Graph must not be extended by a late response."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(authority.renew(ref, lease.lease_id))
        await deps.started.wait()
        deps.clock.advance(20)
        deps.release.set()
        with pytest.raises(SessionDenied):
            await pending
        assert deps.events[-1].reason == "lease_expired"

    _run(exercise())


def test_authority_restart_does_not_accept_old_session_or_lease():
    """A new authority has an independent epoch and no old session state."""
    async def exercise():
        deps = _Dependencies()
        first = deps.authority()
        ref = await first.open_session(TOKEN)
        lease = await first.authorize(ref, FENCE, "d" * 32)
        second = deps.authority()
        with pytest.raises(SessionDenied):
            await second.renew(ref, lease.lease_id)
        new_ref = await second.open_session(TOKEN)
        new_lease = await second.authorize(new_ref, FENCE, "e" * 32)
        assert new_lease.authority_epoch != lease.authority_epoch

    _run(exercise())


def test_expiry_notifications_and_clock_anomaly_invalidate_state():
    """Consumers receive expiry events and clock jumps fail the authority closed."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        lease = await authority.authorize(ref, FENCE, "d" * 32)
        deps.clock.advance(20)
        authority.expire_due()
        assert deps.events[-1].reason == "lease_expired"
        assert deps.events[-1].lease_ids == (lease.lease_id,)
        with pytest.raises(SessionDenied):
            await authority.renew(ref, lease.lease_id)
        deps.clock.wall -= 2
        with pytest.raises(SessionUnavailable):
            await authority.authorize(ref, FENCE, "e" * 32)
        assert deps.events[-1].reason == "clock_or_loop_failure"
        assert [event.sequence for event in deps.events] == [1, 2]
        assert not authority.healthy
        await asyncio.wait_for(authority.wait_unhealthy(), timeout=1)

    _run(exercise())


def test_failed_revocation_notification_poison_authority_without_leaking():
    """A failed observer cannot undo revocation or yield subsequent decisions."""
    async def exercise():
        deps = _Dependencies()

        def broken(event):
            raise RuntimeError("synthetic-secret")

        authority = deps.authority(notify=broken)
        ref = await authority.open_session(TOKEN)
        await authority.authorize(ref, FENCE, "d" * 32)
        second_ref = await authority.open_session(TOKEN)
        await authority.authorize(second_ref, FENCE, "e" * 32)
        watcher = asyncio.create_task(authority.wait_unhealthy())
        await asyncio.sleep(0)
        with pytest.raises(SessionUnavailable) as error:
            authority.revoke_session(ref)
        assert "synthetic-secret" not in str(error.value)
        await asyncio.wait_for(watcher, timeout=1)
        await asyncio.wait_for(authority.wait_unhealthy(), timeout=1)
        assert not authority.healthy
        assert not authority._sessions and not authority._leases
        with pytest.raises(SessionUnavailable):
            await authority.open_session(TOKEN)

    _run(exercise())


@pytest.mark.parametrize("value", [0, -1, 61, True, float("inf"), float("nan")])
def test_lease_maximum_is_strictly_bounded(value):
    """No caller can configure an unbounded or invalid lease maximum."""
    deps = _Dependencies()
    with pytest.raises(ValueError):
        SessionAuthority(
            resolve_user=deps.resolve, get_resource=deps.resource,
            notify_revocation=deps.events.append, tenant_id=TENANT,
            developer_group_id=DEV, max_lease_seconds=value, clock=deps.clock,
        )


@pytest.mark.parametrize("generation", [0, -1, 2**31, True, "1"])
def test_resource_fence_rejects_invalid_controller_generation(generation):
    """Authority fences match the controller's positive 31-bit generation."""
    with pytest.raises(ValueError):
        ResourceFence(ENV, "b" * 32, generation, "policy-1")


@pytest.mark.parametrize("incarnation", ["b" * 31, "B" * 32, "b" * 32 + "\n", "z" * 32])
def test_resource_fence_rejects_invalid_incarnation(incarnation):
    """Only exactly 32 lowercase hexadecimal characters identify an incarnation."""
    with pytest.raises(ValueError):
        ResourceFence(ENV, incarnation, 1, "policy-1")


@pytest.mark.parametrize("connection_id", ["d" * 31, "D" * 32, "d" * 32 + "\n", "z" * 32])
def test_decision_rejects_invalid_connection_id(connection_id):
    """Controller-format connection IDs cannot include suffixes or aliases."""
    async def exercise():
        deps = _Dependencies()
        authority = deps.authority()
        ref = await authority.open_session(TOKEN)
        with pytest.raises(SessionDenied, match="binding"):
            await authority.authorize(ref, FENCE, connection_id)

    _run(exercise())


def test_resource_fence_accepts_controller_generation_limits():
    """Both ends of the supported controller generation range are accepted."""
    assert ResourceFence(ENV, "b" * 32, 1, "policy-1").generation == 1
    assert ResourceFence(ENV, "b" * 32, 2**31 - 1, "policy-1").generation == 2**31 - 1
