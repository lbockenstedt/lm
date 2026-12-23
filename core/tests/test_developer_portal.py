"""Security and contract tests for the isolated Developer portal router."""

import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from developer.portal import routes
from developer.portal.authorization import (
    PortalAuthorizationError,
    VerifiedEntraIdentity,
)
from developer.portal.routes import create_router

TENANT = "10000000-0000-0000-0000-000000000001"
DEV_GROUP = "20000000-0000-0000-0000-000000000001"
ADMIN_GROUP = "20000000-0000-0000-0000-000000000002"
OWNER = "30000000-0000-0000-0000-000000000001"
OTHER = "30000000-0000-0000-0000-000000000002"
ENVIRONMENT_ID = "a" * 32


def _identity(object_id=OWNER, groups=(DEV_GROUP,)):
    """Build a test identity representing a verified Entra provider result."""
    return VerifiedEntraIdentity(TENANT, object_id, frozenset(groups))


class _Manager:
    """In-memory manager implementing the documented portal contract."""

    def __init__(self):
        """Create one environment owned by the primary fixture identity."""
        self.environment = {
            "id": ENVIRONMENT_ID,
            "owner": f"{TENANT}:{OWNER}",
            "request": {
                "mode": "new",
                "branch": "feature/portal",
                "base_branch": "dev",
            },
            "desired": "running",
            "observed": "running",
            "generation": 2,
            "requested_sha": "1" * 40,
            "running_sha": "1" * 40,
            "failure": None,
        }
        self.request_args = None
        self.stopped_by = None
        self.deleted_by = None
        self.list_authorization = None

    async def request_environment(self, **kwargs):
        """Capture a validated create request and return the environment."""
        self.request_args = kwargs
        return self.environment

    async def list_environments(self, **kwargs):
        """Return the shared list and provisioning availability."""
        self.list_authorization = kwargs
        return {"environments": [self.environment], "provisioning_available": True}

    async def get_environment(self, environment_id, **kwargs):
        """Return the fixture environment for its opaque identifier."""
        self.get_authorization = kwargs
        return self.environment if environment_id == ENVIRONMENT_ID else None

    async def stop_environment(self, environment_id, **kwargs):
        """Capture an authorized stop and return the environment."""
        self.stopped_by = kwargs
        return self.environment

    async def delete_environment(self, environment_id, **kwargs):
        """Capture an authorized delete and return the environment."""
        self.deleted_by = kwargs
        return self.environment


def _client(identity, manager=None, allow_writes=True):
    """Mount the portal router with explicit test-only trust dependencies."""
    app = FastAPI()
    manager = manager or _Manager()

    async def resolve_identity(request):
        """Return only the identity injected into this test app."""
        return identity

    async def write_guard(request):
        """Emulate the host's explicit same-origin/CSRF guard."""
        return allow_writes and request.headers.get("x-requested-with") == "DeveloperPortal"

    app.include_router(create_router(
        identity_resolver=resolve_identity,
        write_request_guard=write_guard,
        manager=manager,
        tenant_id=TENANT,
        developer_group_id=DEV_GROUP,
        admin_group_id=ADMIN_GROUP,
    ))
    return TestClient(app), manager


def test_identity_rejects_non_guid_and_freezes_group_membership():
    """Identity uses stable GUIDs and immutable membership values."""
    identity = _identity(groups=[DEV_GROUP])
    assert identity.key == (TENANT, OWNER)
    assert identity.group_ids == frozenset({DEV_GROUP})
    try:
        VerifiedEntraIdentity(TENANT, "alice@example.com", frozenset({DEV_GROUP}))
    except PortalAuthorizationError:
        pass
    else:
        raise AssertionError("email must not be accepted as a stable object ID")


def test_environment_list_hides_owner_identity_and_shows_actions_only_to_owner():
    """Every Developer sees the fleet, while owner controls are identity-bound."""
    client, manager = _client(_identity())
    response = client.get("/api/environments")
    assert response.status_code == 200
    result = response.json()["environments"][0]
    assert result["id"] == ENVIRONMENT_ID
    assert result["actions"] == {"stop": True, "delete": True}
    assert result["owner"] == "You"
    assert OWNER not in response.text
    assert manager.list_authorization["permission"] == "read"


def test_non_owner_cannot_stop_or_delete_but_configured_admin_can():
    """Stop/delete are protected by stable ownership or verified admin group."""
    manager = _Manager()
    client, _ = _client(_identity(OTHER), manager)
    headers = {"x-requested-with": "DeveloperPortal"}
    assert client.post(f"/api/environments/{ENVIRONMENT_ID}/stop",
                       headers=headers).status_code == 403
    assert client.delete(f"/api/environments/{ENVIRONMENT_ID}",
                         headers=headers).status_code == 403
    assert manager.stopped_by is None
    assert manager.deleted_by is None

    admin, _ = _client(_identity(OTHER, (DEV_GROUP, ADMIN_GROUP)), manager)
    headers = {"x-requested-with": "DeveloperPortal"}
    assert admin.post(f"/api/environments/{ENVIRONMENT_ID}/stop",
                      headers=headers).status_code == 202
    assert admin.delete(f"/api/environments/{ENVIRONMENT_ID}",
                        headers=headers).status_code == 202
    assert manager.stopped_by["actor"] == f"{TENANT}:{OTHER}"
    assert manager.stopped_by["permission"] == "stop"
    assert manager.deleted_by["actor"] == f"{TENANT}:{OTHER}"
    assert manager.deleted_by["permission"] == "delete"


def test_unresolved_identity_and_wrong_group_fail_closed():
    """No identity or a non-member identity cannot access the portal."""
    unauthenticated, manager = _client(None)
    assert unauthenticated.get("/api/environments").status_code == 401
    assert manager.request_args is None

    outside_group, _ = _client(_identity(groups=()))
    assert outside_group.get("/api/environments").status_code == 403


def test_environment_api_stays_unavailable_without_private_manager():
    """A missing runtime adapter must not fall through to the operator socket."""
    app = FastAPI()

    async def resolve_identity(request):
        """Return the test identity without enabling manager access."""
        return _identity()

    async def write_guard(request):
        """Allow the request guard so the manager boundary is tested."""
        return True

    app.include_router(create_router(
        identity_resolver=resolve_identity,
        write_request_guard=write_guard,
        tenant_id=TENANT,
        developer_group_id=DEV_GROUP,
    ))
    client = TestClient(app)
    assert client.get("/api/environments").status_code == 503
    response = client.post(
        "/api/environments",
        headers={"Idempotency-Key": "test-key-00000001"},
        json={"mode": "new", "branch": "feature/new", "base_branch": "dev"},
    )
    assert response.status_code == 503


def test_local_session_claims_or_client_actor_are_not_accepted():
    """Request data cannot assert an Entra identity or supply an actor."""
    client, manager = _client(None)
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={
            "mode": "new",
            "branch": "feature/portal",
            "base_branch": "dev",
            "actor": {"tenant_id": TENANT, "object_id": OWNER},
            "auth_type": "entra",
            "groups": [DEV_GROUP],
        },
    )
    assert response.status_code == 401
    assert manager.request_args is None


def test_create_validates_fields_and_passes_server_resolved_identity():
    """Create accepts only the contract fields and uses the resolver identity."""
    manager = _Manager()
    client, _ = _client(_identity(), manager)
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={
            "mode": "new",
            "branch": "feature/portal",
            "base_branch": "dev",
        },
    )
    assert response.status_code == 202
    assert manager.request_args["actor"] == f"{TENANT}:{OWNER}"
    assert manager.request_args["mode"] == "new"
    assert manager.request_args["branch"] == "feature/portal"
    assert manager.request_args["permission"] == "create"


@pytest.mark.parametrize("branch", ["feature/a+b@c;d", "@", "é" * 127 + "a"])
def test_create_accepts_git_branches_up_to_255_utf8_bytes(branch):
    """Valid Git branch and base names reach the manager with trusted identity."""
    client, manager = _client(_identity())
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={"mode": "new", "branch": branch, "base_branch": branch},
    )
    assert response.status_code == 202
    assert manager.request_args["branch"] == branch
    assert manager.request_args["base_branch"] == branch
    assert manager.request_args["actor"] == f"{TENANT}:{OWNER}"
    assert manager.request_args["permission"] == "create"


def test_existing_git_branch_can_be_requested_without_a_base():
    """Existing mode passes its validated branch without creating a base ref."""
    client, manager = _client(_identity())
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={"mode": "existing", "branch": "feature/a+b@c;d", "base_branch": None},
    )
    assert response.status_code == 202
    assert manager.request_args["mode"] == "existing"
    assert manager.request_args["base_branch"] is None


@pytest.mark.parametrize("branch", [
    "é" * 128, "a..b", "part.lock/name", ".hidden/name", "branch name",
    "branch~1", "branch@{1}", "branch\\name", "-option", "@{-1}",
])
@pytest.mark.parametrize("field", ["branch", "base_branch"])
def test_create_rejects_invalid_branch_and_base_ref(field, branch):
    """Invalid or overlong UTF-8 refs never reach the manager."""
    client, manager = _client(_identity())
    payload = {"mode": "new", "branch": "feature/valid", "base_branch": "dev"}
    payload[field] = branch
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json=payload,
    )
    assert response.status_code == 400
    assert manager.request_args is None


@pytest.mark.parametrize("error", [
    OSError("git unavailable"), subprocess.TimeoutExpired("git", 5),
])
def test_branch_validation_failure_is_explicit_and_never_reaches_manager(monkeypatch, error):
    """Git execution failures return unavailable rather than an invalid-ref result."""
    def fail_git(*args, **kwargs):
        """Simulate an unavailable or stalled Git executable."""
        raise error

    monkeypatch.setattr(routes.subprocess, "run", fail_git)
    client, manager = _client(_identity())
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={"mode": "new", "branch": "feature/valid", "base_branch": "dev"},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "Branch validation unavailable"
    assert manager.request_args is None


def test_invalid_branch_and_write_guard_are_rejected():
    """Branch refs are constrained and mutation requests require host CSRF approval."""
    client, manager = _client(_identity())
    headers = {
        "x-requested-with": "DeveloperPortal",
        "Idempotency-Key": "test-key-00000001",
    }
    payload = {
        "mode": "new",
        "branch": "../escape",
        "base_branch": "dev",
    }
    assert client.post("/api/environments", headers=headers,
                       json=payload).status_code == 400
    assert manager.request_args is None

    no_write, denied_manager = _client(_identity(), allow_writes=False)
    payload["branch"] = "feature/portal"
    assert no_write.post("/api/environments", headers=headers,
                         json=payload).status_code == 403
    assert denied_manager.request_args is None


def test_existing_branch_requires_null_base_branch():
    """Existing-branch requests cannot smuggle an unrelated base branch."""
    client, manager = _client(_identity())
    response = client.post(
        "/api/environments",
        headers={
            "x-requested-with": "DeveloperPortal",
            "Idempotency-Key": "test-key-00000001",
        },
        json={
            "mode": "existing",
            "branch": "feature/portal",
            "base_branch": "dev",
        },
    )
    assert response.status_code == 400
    assert manager.request_args is None
