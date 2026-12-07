"""Canonical dashboard rows and fail-closed ownership for legacy agents."""
from copy import deepcopy

import pytest

from routes import dashboard
from test_dashboard_agent_tenant import dashboard_client as dashboard_client, _items


@pytest.mark.parametrize("canonical_first", [False, True])
def test_duplicate_rows_prefer_canonical_identity_without_changing_state(
        dashboard_client, canonical_first):
    """Insertion order cannot double-count or delete migrated agent metadata."""
    client, hub = dashboard_client
    metadata = hub.state.system_state["module_metadata"]
    canonical = {"guid-one": {"tenant_id": "group:tenant-two"}}
    hub.state.system_state["module_metadata"] = (
        canonical | metadata if canonical_first else metadata | canonical)
    before = deepcopy(hub.state.system_state)
    rows = _items(client, "group:tenant-one")
    assert set(rows) == {"guid-one"}
    assert rows["guid-one"]["name"] == "host-one"
    assert (rows["guid-one"]["online"], rows["guid-one"]["status"]) == (True, "green")
    assert hub.state.system_state == before
    response = client.get(
        "/api/dashboard/infra-status", headers={"X-Test-Tenant": "group:tenant-one"})
    assert response.json()["counts"] == {"green": 1, "yellow": 0, "red": 0}
    assert not _items(client, "group:tenant-two")


def test_multiple_legacy_aliases_deduplicate_deterministically(dashboard_client):
    """A missing canonical metadata row still leaves one stable legacy row."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["agent_config"]["guid-one"]["display_name"] = "alias-one"
    state["module_metadata"]["alias-one"] = {"tenant_id": "group:tenant-two"}
    rows = _items(client, "group:tenant-one")
    assert set(rows) == {"alias-one"}
    assert rows["alias-one"]["online"] is True


def test_canonical_row_keeps_a_live_agent_name(dashboard_client):
    """Canonical preference must not replace a known human name with its GUID."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["module_metadata"]["guid-one"] = {}
    del state["agent_config"]["guid-one"]["hostname"]
    hub.agent_info["guid-one"] = {
        "agent_id": "host-one", "spoke_id": "bridge", "last_seen": 990.0}
    rows = _items(client, "group:tenant-one")
    assert set(rows) == {"guid-one"}
    assert rows["guid-one"]["name"] == "host-one"


def test_direct_spoke_and_canonical_agent_are_not_merged(dashboard_client):
    """A matching hostname is not enough to merge a real offline direct spoke."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["module_metadata"]["host-one"]["install_uuid"] = "install-one"
    state["module_metadata"]["guid-one"] = {}
    rows = _items(client, "group:tenant-one")
    assert set(rows) == {"guid-one"}
    assert rows["guid-one"]["online"] is True
    direct = _items(client, "default")["host-one"]
    assert (direct["tenant"], direct["online"]) == ("default", False)


def test_connected_spoke_alias_keeps_its_own_row(dashboard_client):
    """A live spoke's canonical alias cannot be swallowed by agent deduplication."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["module_metadata"]["guid-one"] = {}
    hub._primary_key = lambda value: "bridge" if value == "host-one" else value
    assert set(_items(client, "group:tenant-one")) == {"guid-one"}
    assert _items(client, "default")["host-one"]["online"] is True


def test_ambiguous_alias_does_not_merge_two_canonical_agents(dashboard_client):
    """Reused names cannot combine owners, timestamps, alerts, or counts."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["agent_config"]["guid-two"] = {
        "hostname": "host-one", "client_simulation": {"tenant_id": "group:tenant-two"}}
    state["module_metadata"].update({"guid-one": {}, "guid-two": {}})
    hub.agent_id_alias = {"host-one": "guid-one"}
    hub._agent_primary_key = lambda value: "guid-one" if value == "host-one" else value
    hub.heartbeat.last_seen["bridge:guid-two"] = 100.0
    assert set(_items(client, "group:tenant-one")) == {"guid-one"}
    rows = _items(client, "group:tenant-two")
    assert set(rows) == {"guid-two"}
    assert (rows["guid-two"]["online"], rows["guid-two"]["status"]) == (False, "red")


def test_registry_only_legacy_alias_preserves_current_agent_ownership(dashboard_client):
    """A renamed host's durable alias must not fall back to stale spoke ownership."""
    client, hub = dashboard_client
    hub.state.system_state["agent_config"]["guid-one"]["hostname"] = "new-host"
    hub.agent_id_alias = {"host-one": "guid-one"}
    hub._agent_primary_key = lambda value: hub.agent_id_alias.get(value, value)
    row = _items(client, "group:tenant-one")["host-one"]
    assert (row["tenant"], row["online"]) == ("group:tenant-one", True)
    assert "host-one" not in _items(client, "default")


def test_registry_alias_conflicting_with_current_name_fails_closed(dashboard_client):
    """A stale alias registry cannot override another agent's current name claim."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["agent_config"]["guid-two"] = {
        "hostname": "other-host", "client_simulation": {"tenant_id": "group:tenant-two"}}
    hub.agent_id_alias = {"host-one": "guid-two"}
    hub._agent_primary_key = lambda value: hub.agent_id_alias.get(value, value)
    assert "host-one" not in _items(client, "group:tenant-one")
    assert "host-one" not in _items(client, "group:tenant-two")


def test_agent_config_key_is_not_reinterpreted_as_another_agents_alias(dashboard_client):
    """Canonical ids cannot be captured by another agent's chosen display name."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["module_metadata"]["guid-one"] = {}
    state["agent_config"]["guid-two"] = {
        "display_name": "guid-one", "client_simulation": {"tenant_id": "group:tenant-two"}}
    hub.heartbeat.last_seen = {"bridge:guid-one": 990.0}
    assert _items(client, "group:tenant-one")["guid-one"]["online"] is True
    assert "guid-one" not in _items(client, "group:tenant-two")
    assert "guid-two" not in dashboard.relayed_agent_last_seen(hub)


@pytest.mark.parametrize("canonical_tier,expected", [
    (None, ("error", "red")), ("warning", ("warning", "yellow")), ("none", ("none", "green")),
])
def test_deduplication_preserves_legacy_alert_fallback(
        dashboard_client, canonical_tier, expected):
    """Selecting GUID metadata must not discard the hostname's only active alert."""
    client, hub = dashboard_client
    hub.state.system_state["module_metadata"]["guid-one"] = {}
    alerts = [{"spoke_id": "host-one", "tier": "error"}]
    if canonical_tier is not None:
        alerts.append({"spoke_id": "agent:guid-one", "tier": canonical_tier})
    hub.get_active_spoke_alerts = lambda: alerts
    row = _items(client, "group:tenant-one")["guid-one"]
    assert (row["tier"], row["status"]) == expected


def test_legacy_alert_fallback_uses_highest_matching_alias_severity(dashboard_client):
    """Alias ordering must not downgrade an error when canonical state is absent."""
    client, hub = dashboard_client
    state = hub.state.system_state
    state["module_metadata"]["guid-one"] = {}
    state["agent_config"]["guid-one"]["display_name"] = "alias-one"
    hub.get_active_spoke_alerts = lambda: [
        {"spoke_id": "host-one", "tier": "error"},
        {"spoke_id": "alias-one", "tier": "warning"}]
    row = _items(client, "group:tenant-one")["guid-one"]
    assert (row["tier"], row["status"]) == ("error", "red")


def _unpin(hub, owner="group:tenant-one"):
    """Give the unpinned test host a validated dedicated parent binding."""
    hub.state.system_state["agent_config"]["guid-one"]["client_simulation"] = {}
    hub.state.system_state["module_metadata"]["bridge"]["tenant_id"] = owner
    hub.approved_modules = {"bridge": True}


@pytest.mark.parametrize("live", [False, True])
@pytest.mark.parametrize("module_type", ["hypervisor", "simulation"])
def test_unset_owner_inherits_verified_parent_even_offline(
        dashboard_client, live, module_type):
    """Current parent ownership replaces stale legacy metadata without needing a socket."""
    client, hub = dashboard_client
    _unpin(hub)
    hub.state.system_state["module_metadata"]["bridge"]["module_type"] = module_type
    hub.spoke_module_types["bridge"] = module_type
    hub.active_connections = {}
    if live:
        hub.agent_info = {
            "guid-one": {"spoke_id": "bridge", "last_seen": 990.0}}
        hub.heartbeat.last_seen = {}
    before = deepcopy(hub.state.system_state)
    row = _items(client, "group:tenant-one")["host-one"]
    assert row["tenant"] == "group:tenant-one"
    assert row["online"] is True
    assert "host-one" not in _items(client, "group:tenant-two")
    assert "host-one" not in _items(client, "default")
    assert hub.state.system_state == before


@pytest.mark.parametrize("failure", [
    "no-evidence", "unknown-parent", "unapproved", "wrong-type", "unbound", "tie",
    "newer-invalid-parent",
])
def test_unresolved_owner_is_not_exposed_in_selected_tenants(dashboard_client, failure):
    """Bad parent evidence never falls back to stale metadata or a random shared spoke."""
    client, hub = dashboard_client
    _unpin(hub)
    if failure == "no-evidence":
        hub.heartbeat.last_seen = {}
    elif failure == "unknown-parent":
        hub.heartbeat.last_seen = {"missing:guid-one": 995.0}
    elif failure == "unapproved":
        hub.approved_modules = {}
    elif failure == "wrong-type":
        hub.spoke_module_types["bridge"] = "agent"
    elif failure == "unbound":
        hub.state.system_state["module_metadata"]["bridge"]["tenant_id"] = ""
    elif failure == "tie":
        hub.heartbeat.last_seen["other:guid-one"] = 990.0
    else:
        hub.agent_info["guid-one"] = {"spoke_id": "unknown", "last_seen": 995.0}
    for tenant in ("group:tenant-one", "group:tenant-two", "default", "shared"):
        assert "host-one" not in _items(client, tenant)
    hub._test_admin = True
    row = _items(client, "all")["host-one"]
    assert row["tenant"] == ""


@pytest.mark.parametrize("pin", ["group:tenant-two", "default", "shared"])
def test_explicit_owner_wins_over_parent_even_when_parent_unknown(dashboard_client, pin):
    """An explicit binding does not require parent availability or agreement."""
    client, hub = dashboard_client
    hub.state.system_state["agent_config"]["guid-one"]["client_simulation"]["tenant_id"] = pin
    hub.heartbeat.last_seen = {}
    row = _items(client, pin)["host-one"]
    assert row["tenant"] == pin
    if pin != "shared":
        assert "host-one" not in _items(client, "group:tenant-one")


def test_validated_shared_parent_is_not_a_guessed_shared_fallback(dashboard_client):
    """Only proven shared parentage makes an unpinned agent shared infrastructure."""
    client, hub = dashboard_client
    _unpin(hub, "shared")
    for tenant in ("group:tenant-one", "group:tenant-two", "default"):
        assert _items(client, tenant)["host-one"]["tenant"] == "shared"


def test_latest_parent_evidence_wins_independently_of_order(dashboard_client):
    """An old tenant's parent heartbeat cannot retain ownership after a move."""
    client, hub = dashboard_client
    _unpin(hub)
    state = hub.state.system_state
    state["module_metadata"]["new-bridge"] = {
        "tenant_id": "group:tenant-two", "module_type": "simulation"}
    hub.approved_modules["new-bridge"] = True
    hub.heartbeat.last_seen["new-bridge:guid-one"] = 995.0
    assert "host-one" not in _items(client, "group:tenant-one")
    assert _items(client, "group:tenant-two")["host-one"]["tenant"] == "group:tenant-two"
    hub.heartbeat.last_seen = dict(reversed(list(hub.heartbeat.last_seen.items())))
    assert _items(client, "group:tenant-two")["host-one"]["tenant"] == "group:tenant-two"


def test_parent_and_agent_aliases_resolve_to_canonical_evidence(dashboard_client):
    """Durable pre-migration keys still identify their exact approved parent."""
    client, hub = dashboard_client
    _unpin(hub)
    hub.heartbeat.last_seen = {"old-bridge:host-one": 990.0}
    hub._primary_key = lambda value: "bridge" if value == "old-bridge" else value
    row = _items(client, "group:tenant-one")["host-one"]
    assert row["tenant"] == "group:tenant-one"
    assert row["online"] is True


def test_direct_spoke_alias_does_not_assign_another_agents_owner(dashboard_client):
    """Direct-spoke evidence cannot establish an unrelated agent's inherited tenant."""
    client, hub = dashboard_client
    _unpin(hub)
    state = hub.state.system_state
    state["module_metadata"]["host-one"]["install_uuid"] = "install-one"
    state["module_metadata"]["guid-one"] = {}
    hub.heartbeat.last_seen = {"bridge:host-one": 990.0}
    assert "guid-one" not in _items(client, "group:tenant-one")
    assert "guid-one" not in dashboard.relayed_agent_last_seen(hub)


def test_unrelated_agent_evidence_does_not_assign_ownership(dashboard_client):
    """A healthy shared bridge is not evidence that every host belongs to it."""
    client, hub = dashboard_client
    _unpin(hub, "shared")
    hub.heartbeat.last_seen = {"bridge:guid-other": 999.0}
    assert "host-one" not in _items(client, "group:tenant-one")
