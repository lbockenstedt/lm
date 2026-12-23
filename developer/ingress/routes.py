"""Inspect proposed manager route metadata; this module cannot open a route."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable


_ENVIRONMENT_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


class RouteDenied(Exception):
    """Proposed route metadata was unavailable or malformed."""


@dataclass(frozen=True)
class UnfencedRouteMetadata:
    """Syntactically valid metadata, not authorization to connect."""

    environment_id: str
    generation: int
    host: str
    port: int


def inspect_route_metadata(
    identity_context: object,
    environment_id: str,
    *,
    query_manager: Callable[[object, str], Mapping[str, object] | None] | None = None,
) -> UnfencedRouteMetadata:
    """Inspect proposed route metadata without authorizing any connection.

    The caller must pass a server-established identity context, not browser
    headers. The callback is not authenticated by this function. Loopback and
    generation checks cannot prevent port reuse or bind a connection to a
    runtime; no caller may use this result to forward traffic.
    """
    if (
        identity_context is None
        or not isinstance(environment_id, str)
        or _ENVIRONMENT_ID.fullmatch(environment_id) is None
        or query_manager is None
    ):
        raise RouteDenied("Environment route unavailable")
    route = query_manager(identity_context, environment_id)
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
    return UnfencedRouteMetadata(environment_id, generation, "127.0.0.1", port)
