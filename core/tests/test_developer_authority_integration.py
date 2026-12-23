"""In-process revocation ordering only; this does not test IPC or containment."""

import asyncio

import pytest

from developer.authority_channel import OfflineChannelError
from developer.portal.session_authority import SessionUnavailable
from test_developer_portal_authority_binding import _setup
from test_developer_portal_session_authority import FENCE, TOKEN


@pytest.mark.parametrize("unknown_session", [False, True])
def test_observed_revocation_blocks_pending_manager_binding(unknown_session):
    async def exercise():
        _, authority, ref, registry, binder, first, reservation = await _setup()
        grant = binder.bind_current(first, reservation)
        registry.record(grant)
        draft = registry.prepare(FENCE)
        second = await authority.authorize(ref, FENCE, draft.connection_id)
        pending = binder.bind_current(
            second, registry.finalize(draft, float(second.expires_monotonic))
        )
        observed = []

        def notify(event):
            try:
                observed.append(binder.translate_revocation(event))
            finally:
                registry.block()

        authority._notify = notify
        if unknown_session:
            target = await authority.open_session(TOKEN)
            with pytest.raises(SessionUnavailable):
                authority.revoke_session(target)
            assert not observed
        else:
            authority.revoke_session(ref)
            assert observed[0].session_handle == grant.session_handle
            assert observed[0].lease_handles == (grant.lease_handle, pending.lease_handle)
        with pytest.raises(OfflineChannelError):
            registry.record(pending)
        assert registry.state()["containment_verified"] is False

    asyncio.run(exercise())
