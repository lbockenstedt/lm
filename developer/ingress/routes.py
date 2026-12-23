"""Resolve environment routes through a trusted, authorizing manager."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable


_ENVIRONMENT_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


class RouteDenied(Exception):
    """The trusted manager did not authorize a usable route."""


@dataclass(frozen=True)
class RouteTarget:
    """Validated route data returned by the trusted manager."""

    environment_id: str
    generation: int
    host: str
    port: int


def resolve_route(
    identity_context: object,
    environment_id: str,
    *,
    authorize_and_resolve: Callable[[object, str], Mapping[str, object] | None] | None = None,
) -> RouteTarget:
    """Resolve and validate a manager-owned destination on every call.

    The caller must pass a server-established identity context, not browser
    headers. The trusted manager must authenticate that context, authorize
    access and check environment readiness as one operation.
    """
    if (
        identity_context is None
        or not isinstance(environment_id, str)
        or _ENVIRONMENT_ID.fullmatch(environment_id) is None
        or authorize_and_resolve is None
    ):
        raise RouteDenied("Environment route unavailable")
    route = authorize_and_resolve(identity_context, environment_id)
    if not isinstance(route, Mapping):
        raise RouteDenied("Environment route unavailable")
    generation = route.get("generation")
    port = route.get("port")
    if (
        route.get("environment_id") != environment_id
        or type(generation) is not int
        or generation < 1
        or route.get("host") != "127.0.0.1"
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise RouteDenied("Environment route unavailable")
    return RouteTarget(environment_id, generation, "127.0.0.1", port)
