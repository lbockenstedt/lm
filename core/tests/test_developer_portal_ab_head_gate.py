"""Synthetic tests for the unmounted owner-bound AB head read."""

import asyncio
from dataclasses import replace

import pytest

from developer.portal.ab_head_gate import ABHeadGate, HeadSnapshot, HeadUnavailable
from developer.portal.authorization import VerifiedEntraIdentity
from developer.portal.browser_sessions import BrowserSessions
from developer.portal.delegation import VerifiedUserAccess
from developer.portal.session_authority import SessionAuthority

TENANT = "10000000-0000-0000-0000-000000000001"
USER = "20000000-0000-0000-0000-000000000001"
OTHER = "20000000-0000-0000-0000-000000000002"
GROUP = "30000000-0000-0000-0000-000000000001"
ENV = "a" * 32
TOKEN = "synthetic-server-token"
HEAD = "b" * 40


class Dependencies:
    """Provide private in-memory substitutes for identity, manager and AB."""

    def __init__(self):
        self.identity = VerifiedEntraIdentity(TENANT, USER, frozenset({GROUP}))
        self.snapshot = HeadSnapshot(
            ENV, 1, 0, "running", self.identity.actor, "new", "feature/name",
            "dev", "owner/repo", None,
        )
        self.response_actor = self.identity
        self.sha = HEAD
        self.calls = 0
        self.on_head = None
        self.failure = None
        self.events = []

    async def resolve(self, token):
        assert token == TOKEN
        if self.failure:
            raise self.failure
        return VerifiedUserAccess(self.identity, 1200)

    async def resource(self, env_id):
        raise AssertionError("AB head must use the dedicated manager snapshot")

    async def get_snapshot(self, env_id):
        assert env_id == ENV
        return self.snapshot

    async def dev_head(self, token, repository):
        assert token == TOKEN and repository == "owner/repo"
        self.calls += 1
        if self.on_head:
            await self.on_head()
        return self.response_actor, self.sha

    def setup(self):
        authority = SessionAuthority(
            resolve_user=self.resolve, get_resource=self.resource,
            notify_revocation=self.events.append, tenant_id=TENANT,
            developer_group_id=GROUP, max_lease_seconds=20,
            clock=lambda: (1000.0, 100.0),
        )
        return authority, ABHeadGate(sessions=authority, get_snapshot=self.get_snapshot, ab=self)


def test_head_result_is_bound_to_owner_and_exact_manager_snapshot():
    async def exercise():
        deps = Dependencies()
        authority, gate = deps.setup()
        ref = await authority.open_session(TOKEN)
        result = await gate.dev_head(ref, ENV)
        assert (result.environment_id, result.generation, result.observation_version) == (ENV, 1, 0)
        assert (result.repository, result.branch, result.actor, result.sha) == (
            "owner/repo", "feature/name", deps.identity.actor, HEAD,
        )
        assert TOKEN not in repr(result) and ref not in repr(result)
        assert deps.calls == 1

    asyncio.run(exercise())


@pytest.mark.parametrize("changes", [
    {"environment_id": "c" * 32}, {"owner": f"{TENANT}:{OTHER}"},
    {"generation": True}, {"generation": 0}, {"observation_version": False},
    {"observation_version": -1}, {"desired": "stopped"}, {"mode": "existing"},
    {"base_branch": "main"}, {"repository": "Owner/repo"},
    {"repository": "-owner/repo"},
    {"branch": "feature\nname"}, {"branch_creation": {"state": "started"}},
])
def test_invalid_or_nonowner_manager_intent_never_calls_ab(changes):
    async def exercise():
        deps = Dependencies()
        authority, gate = deps.setup()
        ref = await authority.open_session(TOKEN)
        deps.snapshot = replace(deps.snapshot, **changes)
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)
        assert deps.calls == 0

    asyncio.run(exercise())


@pytest.mark.parametrize("changes", [
    {"generation": 2}, {"observation_version": 1}, {"desired": "stopped"},
    {"owner": f"{TENANT}:{OTHER}"}, {"repository": "owner/other"},
    {"branch": "feature/other"}, {"branch_creation": {"state": "started"}},
])
def test_manager_changes_during_read_discard_the_head(changes):
    async def exercise():
        deps = Dependencies()
        authority, gate = deps.setup()
        ref = await authority.open_session(TOKEN)

        async def change():
            deps.snapshot = replace(deps.snapshot, **changes)

        deps.on_head = change
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)
        assert deps.calls == 1

    asyncio.run(exercise())


def test_logout_or_membership_loss_during_read_discards_head():
    async def exercise(revoke):
        deps = Dependencies()
        authority, gate = deps.setup()
        ref = await authority.open_session(TOKEN)

        async def change():
            if revoke:
                authority.revoke_session(ref)
            else:
                deps.identity = VerifiedEntraIdentity(TENANT, USER, frozenset())

        deps.on_head = change
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)

    asyncio.run(exercise(True))
    asyncio.run(exercise(False))


@pytest.mark.parametrize("event", ["logout", "rotation"])
def test_browser_session_change_during_head_read_discards_result(event):
    """Browser logout or token rotation cannot complete an old owner-bound read."""
    async def exercise():
        deps = Dependencies()
        authority, gate = deps.setup()
        browser = BrowserSessions(authority=authority, origin="https://dev.example", max_lifetime=300)
        credentials = await browser.create(TOKEN)
        access = await browser.authenticate(credentials.cookie, "https://dev.example")

        async def change():
            if event == "logout":
                browser.logout(credentials.cookie, "https://dev.example", credentials.csrf)
            else:
                await browser.refresh(credentials.cookie, "https://dev.example", credentials.csrf, TOKEN)

        deps.on_head = change
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(access.session_ref, ENV)
        assert deps.calls == 1

    asyncio.run(exercise())


def test_rejects_mismatched_ab_actor_and_malformed_head():
    async def exercise():
        deps = Dependencies()
        authority, gate = deps.setup()
        ref = await authority.open_session(TOKEN)
        deps.response_actor = VerifiedEntraIdentity(TENANT, OTHER, frozenset({GROUP}))
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)
        deps.response_actor = deps.identity
        deps.sha = HEAD + "\n"
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)
        deps.sha = "b" * 64
        with pytest.raises(HeadUnavailable):
            await gate.dev_head(ref, ENV)

    asyncio.run(exercise())
