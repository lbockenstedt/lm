"""Offline binding tests; none of these grants authorize a real connection."""

import asyncio
from dataclasses import replace

import pytest

from developer.authority_channel import OfflineGrantRegistry, Reservation
from developer.portal import authority_channel_binding as binding
from developer.portal.session_authority import Revocation, SessionDenied, SessionUnavailable
from test_developer_portal_session_authority import FENCE, TOKEN, _Dependencies


EPOCH = "c" * 64


async def _setup():
    """Create one bound manager draft and a live portal decision."""
    deps = _Dependencies()
    authority = deps.authority()
    ref = await authority.open_session(TOKEN)
    registry = OfflineGrantRegistry(
        EPOCH, authority._epoch, enabled=True, clock=lambda: deps.clock.monotonic,
    )
    draft = registry.prepare(FENCE)
    decision = await authority.authorize(ref, FENCE, draft.connection_id)
    reservation = registry.finalize(draft, float(decision.expires_monotonic))
    binder = binding.OfflineDecisionBinder(authority, EPOCH, enabled=True)
    return deps, authority, ref, registry, binder, decision, reservation


def test_offline_binding_matches_manager_and_reuses_only_session_handle():
    async def exercise():
        deps, authority, ref, registry, binder, first, reservation = await _setup()
        grant = binder.bind_current(first, reservation)
        registry.record(grant)
        assert grant.reservation == reservation
        assert grant.authority_epoch == first.authority_epoch
        assert ref not in repr(grant) and first.lease_id not in repr(grant)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(ref, FENCE, draft.connection_id)
        second_reservation = registry.finalize(draft, float(second.expires_monotonic))
        second_grant = binder.bind_current(second, second_reservation)
        registry.record(second_grant)
        assert grant.session_handle == second_grant.session_handle
        assert grant.lease_handle != second_grant.lease_handle
        assert registry.state()["execution_authorized"] is False
        assert registry.state()["containment_verified"] is False

    asyncio.run(exercise())


@pytest.mark.parametrize("event", ["logout", "expiry", "renewal", "forged"])
def test_bind_rejects_noncurrent_decision_and_permanently_blocks(event):
    async def exercise():
        deps, authority, ref, _, binder, decision, reservation = await _setup()
        if event == "logout":
            authority.revoke_session(ref)
        elif event == "expiry":
            deps.clock.advance(20)
        elif event == "renewal":
            await authority.renew(ref, decision.lease_id)
        else:
            decision = replace(decision)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)

    asyncio.run(exercise())


@pytest.mark.parametrize("field", ["controller_epoch", "fence", "connection_id", "authorization_deadline"])
def test_bind_rejects_mismatched_reservations(field):
    async def exercise():
        _, _, _, _, binder, decision, reservation = await _setup()
        values = {
            "controller_epoch": "e" * 64,
            "fence": replace(FENCE, policy_revision="other-policy"),
            "connection_id": "f" * 32,
            "authorization_deadline": decision.expires_monotonic + 1.0,
        }
        bad = replace(reservation, **{field: values[field]})
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, bad)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)

    asyncio.run(exercise())


def test_replay_capacity_and_entropy_failure_are_fail_closed(monkeypatch):
    async def replay():
        _, _, _, _, binder, decision, reservation = await _setup()
        binder.bind_current(decision, reservation)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)

    async def capacity():
        _, authority, ref, registry, binder, decision, reservation = await _setup()
        binder.bind_current(decision, reservation)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(ref, FENCE, draft.connection_id)
        final = registry.finalize(draft, float(second.expires_monotonic))
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(second, final)

    async def entropy():
        _, _, _, _, binder, decision, reservation = await _setup()
        monkeypatch.setattr(binding.secrets, "token_hex", lambda _: "a" * 32)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)

    asyncio.run(replay())
    monkeypatch.setattr(binding, "_LIMIT", 1)
    asyncio.run(capacity())
    asyncio.run(entropy())


def test_disabled_and_current_decision_guard():
    async def exercise():
        deps, authority, ref, _, _, decision, _ = await _setup()
        with pytest.raises(binding.BindingDenied):
            binding.OfflineDecisionBinder(authority, EPOCH)
        authority.assert_current_decision(decision)
        authority.revoke_session(ref)
        with pytest.raises(SessionDenied):
            authority.assert_current_decision(decision)

    asyncio.run(exercise())


def test_logout_maps_multiple_leases_and_replays_only_same_event():
    async def exercise():
        _, authority, ref, registry, binder, first, reservation = await _setup()
        first_grant = binder.bind_current(first, reservation)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(ref, FENCE, draft.connection_id)
        final = registry.finalize(draft, float(second.expires_monotonic))
        second_grant = binder.bind_current(second, final)
        observed = []
        authority._notify = lambda event: observed.append((event, binder.translate_revocation(event)))
        authority.revoke_session(ref)
        event, translated = observed[0]
        assert translated.authority_epoch == first.authority_epoch
        assert translated.controller_epoch == EPOCH and translated.sequence == "1"
        assert translated.session_handle == first_grant.session_handle == second_grant.session_handle
        assert translated.lease_handles == (first_grant.lease_handle, second_grant.lease_handle)
        assert ref not in repr(translated) and first.lease_id not in repr(translated)
        assert binder.translate_revocation(event) is translated
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(first, reservation)
        with pytest.raises(binding.BindingDenied):
            binder.translate_revocation(replace(event))

    asyncio.run(exercise())


def test_expiry_maps_multiple_events_and_retains_prior_handles():
    async def exercise():
        deps, authority, ref, registry, binder, first, reservation = await _setup()
        first_grant = binder.bind_current(first, reservation)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(ref, FENCE, draft.connection_id)
        second_grant = binder.bind_current(second, registry.finalize(draft, float(second.expires_monotonic)))
        observed = []
        authority._notify = lambda event: observed.append((event, binder.translate_revocation(event)))
        deps.clock.advance(20)
        authority.expire_due()
        assert [translated.sequence for _, translated in observed] == ["1", "2"]
        assert [translated.lease_handles for _, translated in observed] == [
            (first_grant.lease_handle,), (second_grant.lease_handle,),
        ]
        assert binder.translate_revocation(observed[0][0]) is observed[0][1]
        assert all(translated.session_handle == first_grant.session_handle for _, translated in observed)

    asyncio.run(exercise())


@pytest.mark.parametrize("unknown", ["session", "lease"])
def test_real_unknown_revocation_blocks_binder_and_authority(unknown):
    async def exercise():
        _, authority, ref, _, binder, decision, reservation = await _setup()
        binder.bind_current(decision, reservation)
        if unknown == "session":
            ref = await authority.open_session(TOKEN)
        else:
            await authority.authorize(ref, FENCE, "f" * 32)
        authority._notify = binder.translate_revocation
        with pytest.raises(SessionUnavailable):
            authority.revoke_session(ref)
        assert not authority.healthy
        with pytest.raises(binding.BindingDenied):
            binder.bind_current(decision, reservation)

    asyncio.run(exercise())


@pytest.mark.parametrize("kind", ["unpublished", "gap", "duplicate-lease", "other-session", "overflow"])
def test_forged_or_ambiguous_events_fail_closed(kind):
    async def exercise():
        _, authority, ref, _, binder, decision, reservation = await _setup()
        binder.bind_current(decision, reservation)
        sequence = 2 if kind == "gap" else 1
        if kind == "overflow":
            sequence = 2**64
            binder._revocation_sequence = sequence - 1
        leases = (decision.lease_id, decision.lease_id) if kind == "duplicate-lease" else (decision.lease_id,)
        event_ref = "unknown" if kind == "other-session" else ref
        event = Revocation(decision.authority_epoch, sequence, event_ref, leases, "logout")
        if kind != "unpublished":
            authority._publishing = event
        with pytest.raises(binding.BindingDenied):
            binder.translate_revocation(event)
        authority._publishing = None
        with pytest.raises(binding.BindingDenied):
            binder.translate_revocation(event)

    asyncio.run(exercise())


def test_missed_notification_and_cross_session_lease_fail_closed():
    async def missed():
        _, authority, ref, _, binder, decision, reservation = await _setup()
        binder.bind_current(decision, reservation)
        other = await authority.open_session(TOKEN)
        authority.revoke_session(other)
        authority._notify = binder.translate_revocation
        with pytest.raises(SessionUnavailable):
            authority.revoke_session(ref)
        assert not authority.healthy

    async def cross_session():
        _, authority, ref, registry, binder, first, reservation = await _setup()
        binder.bind_current(first, reservation)
        other = await authority.open_session(TOKEN)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(other, FENCE, draft.connection_id)
        binder.bind_current(second, registry.finalize(draft, float(second.expires_monotonic)))
        event = Revocation(first.authority_epoch, 1, ref, (second.lease_id,), "logout")
        authority._publishing = event
        with pytest.raises(binding.BindingDenied):
            binder.translate_revocation(event)
        authority._publishing = None

    asyncio.run(missed())
    asyncio.run(cross_session())


def test_reentrant_authority_notification_poisoned():
    async def exercise():
        _, authority, ref, _, _, _, _ = await _setup()
        other = await authority.open_session(TOKEN)
        authority._notify = lambda event: authority.revoke_session(other)
        with pytest.raises(SessionUnavailable):
            authority.revoke_session(ref)
        assert not authority.healthy
        assert authority._publishing is None

    asyncio.run(exercise())
