"""Focused tests for the unintegrated ingress route contract."""

import pytest

from developer.ingress.routes import RouteDenied, RouteTarget, resolve_route


ENV_ID = "a" * 32


def test_route_requires_explicit_manager_decision():
    """Absent and negative manager decisions fail closed."""
    with pytest.raises(RouteDenied):
        resolve_route(object(), ENV_ID)
    with pytest.raises(RouteDenied):
        resolve_route(object(), ENV_ID, authorize_and_resolve=lambda *_: None)
    with pytest.raises(RouteDenied):
        resolve_route(None, ENV_ID, authorize_and_resolve=lambda *_: pytest.fail("untrusted identity"))


def test_manager_receives_identity_and_environment_on_every_call():
    """Each request must obtain a fresh manager decision."""
    identity = object()
    calls = []

    def manager(context, environment):
        calls.append((context, environment))
        return {"environment_id": ENV_ID, "generation": 1, "host": "127.0.0.1", "port": 8000}

    expected = RouteTarget(ENV_ID, 1, "127.0.0.1", 8000)
    assert resolve_route(identity, ENV_ID, authorize_and_resolve=manager) == expected
    assert resolve_route(identity, ENV_ID, authorize_and_resolve=manager) == expected
    assert calls == [(identity, ENV_ID), (identity, ENV_ID)]


def test_unavailable_route_is_not_cached():
    """A previously ready environment can become unavailable."""
    decisions = iter([
        {"environment_id": ENV_ID, "generation": 1, "host": "127.0.0.1", "port": 8000},
        None,
    ])

    def manager(*_):
        return next(decisions)

    resolve_route(object(), ENV_ID, authorize_and_resolve=manager)
    with pytest.raises(RouteDenied):
        resolve_route(object(), ENV_ID, authorize_and_resolve=manager)


@pytest.mark.parametrize("environment", ["https://example.test", "../other", "", "a" * 33, "A" * 32, None])
def test_untrusted_environment_is_not_sent_to_manager(environment):
    """A URL or malformed identifier cannot choose a destination."""
    def manager(*_):
        pytest.fail("manager must not receive malformed identifiers")

    with pytest.raises(RouteDenied):
        resolve_route(object(), environment, authorize_and_resolve=manager)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("environment_id", "b" * 32),
        ("generation", 0),
        ("generation", True),
        ("host", "127.0.0.2"),
        ("host", "localhost"),
        ("host", "https://example.test"),
        ("port", 0),
        ("port", 65536),
        ("port", True),
    ],
)
def test_invalid_manager_result_is_denied(field, value):
    """Wrong environments and unsafe or malformed endpoints fail closed."""
    route = {"environment_id": ENV_ID, "generation": 1, "host": "127.0.0.1", "port": 8000}
    route[field] = value
    with pytest.raises(RouteDenied):
        resolve_route(object(), ENV_ID, authorize_and_resolve=lambda *_: route)


def test_manager_errors_do_not_grant_access():
    """Manager errors propagate instead of becoming successful routes."""
    def manager(*_):
        raise RuntimeError("unavailable")

    with pytest.raises(RuntimeError):
        resolve_route(object(), ENV_ID, authorize_and_resolve=manager)
