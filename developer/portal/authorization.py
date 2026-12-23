"""Fail-closed identity and ownership checks for the Developer portal.

The host integration must supply ``VerifiedEntraIdentity`` only after it has
authenticated the request against Entra and resolved group membership from a
trusted source. LM's mutable ``auth_type`` and group-permission session fields
are intentionally not accepted as identity evidence.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


class PortalAuthorizationError(Exception):
    """Raised when a portal identity or access policy is invalid."""


def _guid(value: object, field: str) -> str:
    """Return a canonical GUID or reject an invalid identity field."""
    if not isinstance(value, str) or not _GUID_RE.fullmatch(value):
        raise PortalAuthorizationError(f"invalid {field}")
    return value.lower()


@dataclass(frozen=True, slots=True)
class VerifiedEntraIdentity:
    """Immutable Entra identity material supplied by a trusted host adapter.

    ``group_ids`` must represent verified Entra memberships, not values copied
    from a request body or LM's mutable permission-group session snapshot.
    """

    tenant_id: str
    object_id: str
    group_ids: frozenset[str]

    def __post_init__(self) -> None:
        """Validate and freeze the stable Entra identifiers."""
        object.__setattr__(self, "tenant_id", _guid(self.tenant_id, "tenant id"))
        object.__setattr__(self, "object_id", _guid(self.object_id, "object id"))
        try:
            groups = frozenset(_guid(group, "group id") for group in self.group_ids)
        except TypeError as exc:
            raise PortalAuthorizationError("invalid group ids") from exc
        object.__setattr__(self, "group_ids", groups)

    @property
    def key(self) -> tuple[str, str]:
        """Return the stable tenant/object identity pair."""
        return self.tenant_id, self.object_id

    @property
    def actor(self) -> str:
        """Return the stable manager key; never include email or display name."""
        return f"{self.tenant_id}:{self.object_id}"


def require_developer(
    identity: object,
    *,
    tenant_id: str,
    developer_group_id: str,
) -> VerifiedEntraIdentity:
    """Require a verified Entra identity from the configured tenant/group."""
    if type(identity) is not VerifiedEntraIdentity:
        raise PortalAuthorizationError("verified Entra identity required")
    expected_tenant = _guid(tenant_id, "configured tenant id")
    expected_group = _guid(developer_group_id, "configured developer group id")
    if identity.tenant_id != expected_tenant:
        raise PortalAuthorizationError("identity is outside the configured tenant")
    if expected_group not in identity.group_ids:
        raise PortalAuthorizationError("Developer group membership required")
    return identity


def may_manage_environment(
    identity: VerifiedEntraIdentity,
    environment: Mapping[str, object],
    *,
    admin_group_id: str = "",
) -> bool:
    """Allow stop/delete only to the environment owner or configured admins."""
    if admin_group_id and _guid(admin_group_id, "configured admin group id") in identity.group_ids:
        return True
    owner = environment.get("owner")
    if isinstance(owner, str) and len(owner) <= 256:
        return owner == identity.actor
    owner = environment.get("owner_identity")
    if not isinstance(owner, Mapping):
        return False
    try:
        owner_key = (
            _guid(owner.get("tenant_id"), "owner tenant id"),
            _guid(owner.get("object_id"), "owner object id"),
        )
    except PortalAuthorizationError:
        return False
    return owner_key == identity.key
