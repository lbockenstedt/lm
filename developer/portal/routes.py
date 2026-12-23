"""HTTP routes for the isolated Developer portal.

The caller must inject an Entra identity resolver, a write-request/CSRF guard,
and a manager client. There are deliberately no defaults that fall back to LM
permissions, a local account, or an actor identity supplied by the browser.
"""

from __future__ import annotations

import asyncio
import re
import subprocess
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

from fastapi import APIRouter, HTTPException, Request

from .authorization import (
    PortalAuthorizationError,
    VerifiedEntraIdentity,
    may_manage_environment,
    require_developer,
)

_ENVIRONMENT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{16,128}$")
_REQUEST_FIELDS = {"mode", "branch", "base_branch"}

IdentityResolver = Callable[[Request], Awaitable[VerifiedEntraIdentity | None]]
WriteRequestGuard = Callable[[Request], Awaitable[bool]]


class DeveloperEnvironmentManager(Protocol):
    """Manager adapter required by the portal HTTP boundary."""

    async def request_environment(self, **request: Any) -> Mapping[str, Any]:
        """Durably accept a create request after explicit create authorization."""

    async def list_environments(self, **authorization: Any) -> Mapping[str, Any]:
        """Return all environments and provisioning availability after read authorization."""

    async def get_environment(self, environment_id: str, **authorization: Any) -> Mapping[str, Any] | None:
        """Return one environment after read authorization."""

    async def stop_environment(self, environment_id: str, **authorization: Any) -> Mapping[str, Any]:
        """Stop an environment after applying the manager's own authorization."""

    async def delete_environment(self, environment_id: str, **authorization: Any) -> Mapping[str, Any]:
        """Delete an environment after applying the manager's own authorization."""


def _valid_branch(value: object) -> bool:
    """Apply the manager's exact Git branch and UTF-8 length policy."""
    if not isinstance(value, str) or not value:
        return False
    try:
        if len(value.encode("utf-8")) > 255:
            return False
    except UnicodeEncodeError:
        return False
    if value.startswith(("-", "@{")):
        return False
    try:
        result = subprocess.run(
            ["git", "check-ref-format", "--branch", value],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Unable to validate branch name") from exc
    return result.returncode == 0 and result.stdout.rstrip("\n") == value


def _public_environment(
    record: Mapping[str, Any],
    identity: VerifiedEntraIdentity,
    *,
    admin_group_id: str,
) -> dict[str, Any]:
    """Project manager data into the minimal portal response shape."""
    environment_id = record.get("id")
    owner = record.get("owner")
    if (
        not isinstance(environment_id, str)
        or not _ENVIRONMENT_ID_RE.fullmatch(environment_id)
        or not isinstance(owner, str)
        or len(owner) > 256
    ):
        raise HTTPException(status_code=502, detail="Invalid environment manager response")
    manageable = may_manage_environment(
        identity,
        {"owner": owner},
        admin_group_id=admin_group_id,
    )
    request = record.get("request")
    if not isinstance(request, Mapping):
        raise HTTPException(status_code=502, detail="Invalid environment manager response")
    is_owner = owner == identity.actor
    fields = ("desired", "observed", "generation", "requested_sha",
              "running_sha", "created_at", "updated_at", "failure")
    result: dict[str, Any] = {
        "id": environment_id,
        "owner": "You" if is_owner else "Another developer",
        "request": {
            "mode": request.get("mode"),
            "branch": request.get("branch"),
            "base_branch": request.get("base_branch"),
        },
    }
    for field in fields:
        value = record.get(field)
        if value is not None and not isinstance(value, (str, int, float, bool, dict, list)):
            raise HTTPException(status_code=502, detail="Invalid environment manager response")
        result[field] = value
    result["actions"] = {"stop": manageable, "delete": manageable}
    return result


def create_router(
    *,
    identity_resolver: IdentityResolver,
    write_request_guard: WriteRequestGuard,
    manager: DeveloperEnvironmentManager | None = None,
    tenant_id: str,
    developer_group_id: str,
    admin_group_id: str = "",
) -> APIRouter:
    """Build routes using explicit, fail-closed host and manager dependencies."""
    if not callable(identity_resolver) or not callable(write_request_guard):
        raise ValueError("trusted identity and write-request guards are required")  # noqa: TRY004
    router = APIRouter(tags=["developer-portal"])

    async def _identity(request: Request) -> VerifiedEntraIdentity:
        """Resolve and authorize a verified Entra Developer for this request."""
        if manager is None:
            raise HTTPException(status_code=503, detail="Private environment manager is not integrated")
        identity = await identity_resolver(request)
        if identity is None:
            raise HTTPException(status_code=401, detail="Entra sign-in required")
        try:
            return require_developer(
                identity,
                tenant_id=tenant_id,
                developer_group_id=developer_group_id,
            )
        except PortalAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    async def _guard_write(request: Request) -> None:
        """Require the host's same-origin/CSRF validation before mutations."""
        if not await write_request_guard(request):
            raise HTTPException(status_code=403, detail="Write request was not authorized")

    async def _read_json(request: Request) -> dict[str, Any]:
        """Parse a strict JSON object for environment creation."""
        try:
            data = await request.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Valid JSON is required") from exc
        if not isinstance(data, dict) or set(data) != _REQUEST_FIELDS:
            raise HTTPException(status_code=400, detail="Invalid environment request fields")
        return data

    async def _find_environment(
        environment_id: str,
        identity: VerifiedEntraIdentity,
    ) -> Mapping[str, Any]:
        """Fetch a valid opaque environment ID or return a 404."""
        if not _ENVIRONMENT_ID_RE.fullmatch(environment_id):
            raise HTTPException(status_code=404, detail="Environment not found")
        try:
            record = await manager.get_environment(
                environment_id,
                actor=identity.actor,
                principal=identity,
                permission="read",
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment lookup is not available") from exc
        if record is None:
            raise HTTPException(status_code=404, detail="Environment not found")
        return record

    @router.get("/api/environments")
    async def list_environments(request: Request):
        """List every environment to an authorized Developer."""
        identity = await _identity(request)
        try:
            response = await manager.list_environments(
                actor=identity.actor,
                principal=identity,
                permission="read",
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment listing is not available") from exc
        if (
            not isinstance(response, Mapping)
            or not isinstance(response.get("environments"), list)
            or not isinstance(response.get("provisioning_available"), bool)
        ):
            raise HTTPException(status_code=502, detail="Invalid environment manager response")
        return {
            "environments": [
                _public_environment(record, identity, admin_group_id=admin_group_id)
                for record in response["environments"]
            ],
            "provisioning_available": response["provisioning_available"],
        }

    @router.post("/api/environments", status_code=202)
    async def request_environment(request: Request):
        """Request a branch environment using the server-resolved identity."""
        await _guard_write(request)
        identity = await _identity(request)
        data = await _read_json(request)
        mode = data["mode"]
        branch = data["branch"]
        base_branch = data["base_branch"]
        idempotency_key = request.headers.get("idempotency-key", "")
        if mode not in ("new", "existing"):
            raise HTTPException(status_code=400, detail="Invalid mode or branch")
        if mode == "existing" and base_branch is not None:
            raise HTTPException(status_code=400, detail="Existing branches must not specify a base")
        if not _IDEMPOTENCY_RE.fullmatch(idempotency_key):
            raise HTTPException(status_code=400, detail="Invalid idempotency key")
        try:
            if not await asyncio.to_thread(_valid_branch, branch):
                raise HTTPException(status_code=400, detail="Invalid mode or branch")
            if mode == "new" and not await asyncio.to_thread(_valid_branch, base_branch):
                raise HTTPException(status_code=400, detail="A valid base branch is required")
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Branch validation unavailable") from exc
        try:
            availability = await manager.list_environments(
                actor=identity.actor,
                principal=identity,
                permission="read",
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment provisioning is not available") from exc
        if not isinstance(availability, Mapping) or availability.get("provisioning_available") is not True:
            raise HTTPException(status_code=503, detail="Environment provisioning is not available")
        try:
            record = await manager.request_environment(
                actor=identity.actor,
                principal=identity,
                permission="create",
                mode=mode,
                branch=branch,
                base_branch=base_branch,
                idempotency_key=idempotency_key,
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment provisioning is not available") from exc
        return {
            "environment": _public_environment(
                record, identity, admin_group_id=admin_group_id
            )
        }

    @router.get("/api/environments/{environment_id}")
    async def get_environment(environment_id: str, request: Request):
        """Return one environment to an authorized Developer."""
        identity = await _identity(request)
        record = await _find_environment(environment_id, identity)
        return {
            "environment": _public_environment(
                record, identity, admin_group_id=admin_group_id
            )
        }

    async def _authorize_owner_or_admin(
        environment_id: str, identity: VerifiedEntraIdentity
    ) -> Mapping[str, Any]:
        """Enforce owner/admin control before requesting a manager mutation."""
        record = await _find_environment(environment_id, identity)
        if not may_manage_environment(identity, record, admin_group_id=admin_group_id):
            raise HTTPException(status_code=403, detail="Environment owner or admin required")
        return record

    @router.post("/api/environments/{environment_id}/stop", status_code=202)
    async def stop_environment(environment_id: str, request: Request):
        """Stop an environment only for its owner or configured admin group."""
        await _guard_write(request)
        identity = await _identity(request)
        await _authorize_owner_or_admin(environment_id, identity)
        try:
            record = await manager.stop_environment(
                environment_id,
                actor=identity.actor,
                principal=identity,
                permission="stop",
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment stop is not available") from exc
        return {
            "environment": _public_environment(
                record, identity, admin_group_id=admin_group_id
            )
        }

    @router.delete("/api/environments/{environment_id}", status_code=202)
    async def delete_environment(environment_id: str, request: Request):
        """Delete an environment only for its owner or configured admin group."""
        await _guard_write(request)
        identity = await _identity(request)
        await _authorize_owner_or_admin(environment_id, identity)
        try:
            record = await manager.delete_environment(
                environment_id,
                actor=identity.actor,
                principal=identity,
                permission="delete",
            )
        except NotImplementedError as exc:
            raise HTTPException(status_code=503, detail="Environment deletion is not available") from exc
        return {
            "environment": _public_environment(
                record, identity, admin_group_id=admin_group_id
            )
        }

    return router
