"""Synthetic lifecycle and race tests for the unmounted browser sessions."""

import asyncio

import pytest

from developer.portal.authorization import VerifiedEntraIdentity
from developer.portal.browser_sessions import (
    BrowserCredentials,
    BrowserDenied,
    BrowserSessions,
    BrowserUnavailable,
)
from developer.portal.delegation import DelegationDenied, VerifiedUserAccess
from developer.portal.session_authority import ResourceFence, ResourceSnapshot, SessionAuthority


TENANT = "10000000-0000-0000-0000-000000000001"
USER = "20000000-0000-0000-0000-000000000001"
OTHER = "20000000-0000-0000-0000-000000000002"
GROUP = "30000000-0000-0000-0000-000000000001"
ORIGIN = "https://developer.example"


class Dependencies:
    """Provide deterministic server-held credentials, time and revocation."""

    def __init__(self):
        self.wall = 1000.0
        self.monotonic = 100.0
        self.events = []
        self.groups = frozenset({GROUP})
        self.block_token = None
        self.block_call = None
        self.calls = {}
        self.started = None
        self.release = None
        self.fail_notify = False

    async def resolve(self, token):
        self.calls[token] = self.calls.get(token, 0) + 1
        if token == self.block_token and self.calls[token] == self.block_call:
            self.started.set()
            await self.release.wait()
        if token == "denied":
            raise DelegationDenied("synthetic-secret")
        identity = VerifiedEntraIdentity(TENANT, OTHER if token == "other" else USER, self.groups)
        return VerifiedUserAccess(identity, 1400 if token == "new" else 1200)

    async def resource(self, _):
        return None

    def notify(self, event):
        self.events.append(event)
        if self.fail_notify:
            raise RuntimeError("synthetic-secret")

    def make(self):
        authority = SessionAuthority(
            resolve_user=self.resolve, get_resource=self.resource,
            notify_revocation=self.notify, tenant_id=TENANT, developer_group_id=GROUP,
            max_lease_seconds=20, clock=lambda: (self.wall, self.monotonic),
        )
        return authority, BrowserSessions(authority=authority, origin=ORIGIN, max_lifetime=300)

    def advance(self, seconds):
        self.wall += seconds
        self.monotonic += seconds


def test_create_authenticate_cookie_and_csrf_never_expose_lm_token():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        credential = await browsers.create("old")
        assert "old" not in repr(credential)
        assert credential.cookie != credential.csrf
        assert credential.cookie_header().startswith("__Host-dev_portal_session=")
        assert "; Path=/; Secure; HttpOnly; SameSite=Strict" in credential.cookie_header()
        assert "Max-Age" not in credential.cookie_header()
        access = await browsers.authenticate(credential.cookie, ORIGIN)
        assert access.session_ref in authority._sessions
        assert access.session_ref not in repr(access)
        assert credential.cookie not in repr(browsers._records)
        assert credential.csrf not in repr(browsers._records)
        await browsers.authenticate(credential.cookie, ORIGIN, csrf=credential.csrf, mutation=True)

    asyncio.run(exercise())


@pytest.mark.parametrize("origin", ["", "null", "http://developer.example", "https://evil.example"])
def test_wrong_or_missing_origin_is_denied(origin):
    async def exercise():
        _, browsers = Dependencies().make()
        credential = await browsers.create("old")
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(credential.cookie, origin, csrf=credential.csrf, mutation=True)

    asyncio.run(exercise())


def test_bad_csrf_cannot_logout_or_rotate():
    async def exercise():
        _, browsers = Dependencies().make()
        credential = await browsers.create("old")
        with pytest.raises(BrowserDenied):
            browsers.logout(credential.cookie, ORIGIN, "x" * 43)
        with pytest.raises(BrowserDenied):
            await browsers.refresh(credential.cookie, ORIGIN, "x" * 43, "new")
        await browsers.authenticate(credential.cookie, ORIGIN)

    asyncio.run(exercise())


def test_cookie_credentials_reject_header_injection():
    with pytest.raises(ValueError):
        BrowserCredentials("x" * 43 + "\r\nInjected: yes", "y" * 43)


@pytest.mark.parametrize("origin", [
    "https://developer.example?", "https://developer.example#", "https://developer.example/",
    "https://user@developer.example", "http://developer.example",
])
def test_invalid_configured_origin_is_rejected(origin):
    async def exercise():
        authority, _ = Dependencies().make()
        with pytest.raises(ValueError):
            BrowserSessions(authority=authority, origin=origin, max_lifetime=300)

    asyncio.run(exercise())


def test_refresh_rotates_credentials_revokes_old_and_preserves_hard_deadline():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        old_access = await browsers.authenticate(old.cookie, ORIGIN)
        deps.advance(50)
        new = await browsers.refresh(old.cookie, ORIGIN, old.csrf, "new")
        assert new.cookie != old.cookie and new.csrf != old.csrf
        assert old_access.session_ref not in authority._sessions
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(old.cookie, ORIGIN)
        await browsers.authenticate(new.cookie, ORIGIN, csrf=new.csrf, mutation=True)
        deps.advance(250)
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(new.cookie, ORIGIN)
        assert not authority._sessions

    asyncio.run(exercise())


def test_refresh_rejects_identity_change_and_cleans_new_authority_session():
    async def exercise():
        _, browsers = Dependencies().make()
        authority = browsers._authority
        old = await browsers.create("old")
        original_ref = (await browsers.authenticate(old.cookie, ORIGIN)).session_ref
        with pytest.raises(BrowserDenied):
            await browsers.refresh(old.cookie, ORIGIN, old.csrf, "other")
        assert set(authority._sessions) == {original_ref}
        await browsers.authenticate(old.cookie, ORIGIN)

    asyncio.run(exercise())


def test_logout_during_refresh_cannot_revive_session_or_leak_new_ref():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        deps.block_token, deps.block_call = "new", 1
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(browsers.refresh(old.cookie, ORIGIN, old.csrf, "new"))
        await deps.started.wait()
        browsers.logout(old.cookie, ORIGIN, old.csrf)
        deps.release.set()
        with pytest.raises(BrowserDenied):
            await pending
        assert not authority._sessions and not browsers._records

    asyncio.run(exercise())


def test_cancel_after_new_session_open_revokes_orphan():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        old_ref = (await browsers.authenticate(old.cookie, ORIGIN)).session_ref
        deps.block_token, deps.block_call = "new", 2
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        pending = asyncio.create_task(browsers.refresh(old.cookie, ORIGIN, old.csrf, "new"))
        await deps.started.wait()
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert set(authority._sessions) == {old_ref}

    asyncio.run(exercise())


def test_concurrent_refreshes_have_one_winner_and_no_orphan():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        deps.block_token, deps.block_call = "new", 1
        deps.started, deps.release = asyncio.Event(), asyncio.Event()
        first = asyncio.create_task(browsers.refresh(old.cookie, ORIGIN, old.csrf, "new"))
        await deps.started.wait()
        winner = await browsers.refresh(old.cookie, ORIGIN, old.csrf, "new")
        deps.release.set()
        with pytest.raises(BrowserDenied):
            await first
        assert len(authority._sessions) == len(browsers._records) == 1
        await browsers.authenticate(winner.cookie, ORIGIN)

    asyncio.run(exercise())


def test_revocation_failure_poison_clears_all_browser_sessions():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        deps.fail_notify = True
        with pytest.raises(BrowserUnavailable):
            await browsers.refresh(old.cookie, ORIGIN, old.csrf, "new")
        assert not authority.healthy and not browsers._records and not authority._sessions
        with pytest.raises(BrowserUnavailable):
            await browsers.authenticate(old.cookie, ORIGIN)

    asyncio.run(exercise())


def test_logout_revokes_active_authority_lease():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        fence = ResourceFence("a" * 32, "b" * 32, 1, "policy-1")

        async def resource(_):
            return ResourceSnapshot(fence, f"{TENANT}:{USER}")

        authority._get_resource = resource
        credential = await browsers.create("old")
        access = await browsers.authenticate(credential.cookie, ORIGIN)
        lease = await authority.authorize(access.session_ref, fence, "c" * 32)
        browsers.logout(credential.cookie, ORIGIN, credential.csrf)
        assert deps.events[-1].lease_ids == (lease.lease_id,)
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(credential.cookie, ORIGIN)

    asyncio.run(exercise())


def test_membership_loss_clears_mapping_and_local_session():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        deps.groups = frozenset()
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(old.cookie, ORIGIN)
        assert not authority._sessions and not browsers._records

    asyncio.run(exercise())


def test_expiry_sweep_and_per_identity_capacity_fail_closed():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        credentials = [await browsers.create("old") for _ in range(8)]
        with pytest.raises(BrowserUnavailable):
            await browsers.create("old")
        assert len(authority._sessions) == len(browsers._records) == 8
        deps.advance(200)
        browsers.expire_due()
        assert not authority._sessions and not browsers._records
        with pytest.raises(BrowserDenied):
            await browsers.authenticate(credentials[0].cookie, ORIGIN)

    asyncio.run(exercise())


def test_sweep_removes_an_externally_revoked_session():
    async def exercise():
        authority, browsers = Dependencies().make()
        credential = await browsers.create("old")
        access = await browsers.authenticate(credential.cookie, ORIGIN)
        authority.revoke_session(access.session_ref)
        browsers.expire_due()
        assert not browsers._records

    asyncio.run(exercise())


def test_backward_clock_poisons_browser_registry():
    async def exercise():
        deps = Dependencies()
        authority, browsers = deps.make()
        old = await browsers.create("old")
        deps.wall -= 1
        with pytest.raises(BrowserUnavailable):
            await browsers.authenticate(old.cookie, ORIGIN)
        assert not authority.healthy and not browsers._records

    asyncio.run(exercise())
