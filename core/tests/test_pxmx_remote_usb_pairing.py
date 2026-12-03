"""Remote USB API tests for tenant ownership, exact-spoke delivery and state."""

import copy
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import access
from routes import pxmx


class _State:
    """Provide the tenant and agent state used by the pairing routes."""

    def __init__(self):
        self.system_state = {
            "active_tenant": "acme",
            "agent_config": {
                "exporter": {
                    "client_simulation": {
                        "tenant_id": "acme", "tenant_pinned": True,
                    },
                },
                "importer": {
                    "client_simulation": {
                        "enabled": True, "tenant_id": "acme", "tenant_pinned": True,
                    },
                },
            },
            "module_metadata": {
                "pxmx-spoke": {"tenant_id": "acme", "module_type": "hypervisor"},
                "cs-spoke": {"tenant_id": "acme", "module_type": "simulation"},
            },
        }
        self.tenant_state = {"tenants": {"acme": {"name": "Acme"}}}

    def is_agent_decommissioned(self, _agent_id):
        """Return the active state used by live-roster fixtures."""
        return False

    def tenant_key(self, tenant_id):
        """Resolve only a stored tenant or the built-in Admin tenant."""
        tenant_id = str(tenant_id or "").strip()
        return tenant_id if tenant_id in {"acme", "default", "shared"} else None

    def get_spoke_tenant(self, spoke_id):
        """Return the saved tenant binding for one parent spoke."""
        return (self.system_state["module_metadata"].get(spoke_id) or {}).get("tenant_id")

    def _mark_dirty(self):
        """Accept state persistence notifications."""


class _SimulationsStore:
    """Return one platform-certified USB device."""

    def __init__(self):
        """Seed one approved device for the pairing fixtures."""
        self.devices = [{"vidpid": "1234:abcd", "type": "storage", "label": "USB storage"}]

    async def get_global_usb_vidpids(self):
        """Return the global certificate list."""
        return list(self.devices)

    async def get_hub_config(self, tenant_id):
        """Return no tenant-specific overrides."""
        assert tenant_id == "acme"
        return {"hub_config": {"usb_vidpids": []}}


class _Hub:
    """Fake connected parent spokes and record exact config destinations."""

    def __init__(self):
        self.state = _State()
        self.simulations_store = _SimulationsStore()
        self.approved_modules = {"pxmx-spoke": True, "cs-spoke": True}
        self.spoke_module_types = {
            "pxmx-spoke": "hypervisor", "cs-spoke": "simulation",
        }
        self.agent_info = {}
        self.agent_aliases = {}
        self.heartbeat = SimpleNamespace(
            last_seen={},
            get_status=lambda _key: SimpleNamespace(value="RED"),
        )
        self.pushes = []
        self.queried_spokes = []
        self.scoped_spoke_queries = []
        self.fail_push = False
        self.fail_next_spoke = None
        self.connected_spokes = {"pxmx-spoke", "cs-spoke"}

    def _agent_primary_key(self, agent_id):
        """Use agent IDs directly as primary keys."""
        return self.agent_aliases.get(agent_id, agent_id)

    def _primary_key(self, spoke_id):
        """Use spoke IDs directly as primary keys."""
        return spoke_id

    def get_all_spokes_by_type(self, module_type):
        """Return the connected spokes by advertised module type."""
        return {
            "hypervisor": ["pxmx-spoke", "other-tenant-spoke"],
            "simulation": ["cs-spoke"],
        }.get(module_type, [])

    def get_hypervisor_spokes_for_tenant(self, tenant_id):
        """Return only the selected tenant's visible, approved agent spokes."""
        self.scoped_spoke_queries.append(tenant_id)
        return ["pxmx-spoke", "cs-spoke"] if tenant_id == "acme" else []

    def get_spoke_events(self, *_args, **_kwargs):
        """Return no identity events for the pairing fixtures."""
        return []

    async def request_response(self, spoke_id, command, payload, timeout=15.0):
        """Return the one live agent hosted by each connected spoke."""
        if command != "GET_AGENTS":
            raise AssertionError(f"Unexpected command: {command}")
        self.queried_spokes.append(spoke_id)
        if spoke_id == "other-tenant-spoke":
            raise RuntimeError("unrelated tenant spoke is offline")
        agent_id = "exporter" if spoke_id == "pxmx-spoke" else "importer"
        return {"payload": {"data": {"agents": [{"agent_id": agent_id}]}}}

    async def push_or_queue_to_spoke(self, spoke_id, command, payload):
        """Record a config push and optionally report it as queued."""
        self.pushes.append((spoke_id, command, payload))
        if self.fail_next_spoke == spoke_id:
            self.fail_next_spoke = None
            return {
                "queued": False,
                "result": {"payload": {"data": {"status": "ERROR", "message": "rejected"}}},
            }
        if self.fail_push:
            return {"queued": True, "result": None}
        return {
            "queued": False,
            "result": {"payload": {"data": {"status": "SUCCESS"}}},
        }

    def get_spoke_for_agent(self, agent_id, fallback_hypervisor=False):
        """Return the agent's known parent spoke for legacy config routes."""
        return "pxmx-spoke" if agent_id == "exporter" else "cs-spoke"

    def is_spoke_in_contact(self, spoke_id):
        """Return whether a parent spoke is available for live ownership checks."""
        return spoke_id in self.connected_spokes

    def get_hypervisor_spoke(self):
        """Return the hypervisor parent for legacy config routes."""
        return "pxmx-spoke"


def _client(monkeypatch, hub, admin=True, session=None):
    """Register PXMX routes with a fixed session and explicit admin policy."""
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared", raising=False)
    pxmx._AGENTS_CACHE.update(data=None, ts=0.0, refreshing=False)
    pxmx._AGENTS_SCOPED_CACHE.clear()
    app = FastAPI()
    app.state.hub = hub
    async def _filter_tenant(request, data, module, ip_fields, explicit=None, **kwargs):
        """Leave fixture payloads unchanged."""
        return data
    ctx = SimpleNamespace(
        _session_user=lambda request: session or {"user": {"role": "admin"}},
        _is_admin=lambda session: admin,
        _resolve_tenant=lambda request, explicit=None: explicit,
        _filter_tenant=_filter_tenant,
        _trigger_vm_sync_after_pxmx_edit=lambda *args: None,
    )
    pxmx.register(app, hub, ctx)
    return TestClient(app, raise_server_exceptions=False)


def _pair_body(**overrides):
    """Build a valid pair request with manually verified private addresses."""
    body = {
        "tenant_id": "acme",
        "exporter_agent_id": "exporter",
        "importer_agent_id": "importer",
        "exporter_address": "172.16.4.10",
        "importer_address": "172.16.4.20",
    }
    return {**body, **overrides}


def test_pair_uses_certified_usb_and_exact_owning_spokes(monkeypatch):
    """A valid pair persists policy and pushes only to the verified parents."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    response = client.post("/api/pxmx/remote-usb/pair", json=_pair_body())

    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"
    config = hub.state.system_state["agent_config"]
    exporter = config["exporter"]["remote_usb"]["exporter"]
    importer = config["importer"]["remote_usb"]["importer"]
    assert exporter["allowed_clients"] == ["172.16.4.20"]
    assert exporter["vidpids"] == ["1234:abcd"]
    assert importer["sources"] == [{
        "agent_id": "exporter",
        "address": "172.16.4.10",
        "vidpids": ["1234:abcd"],
    }]
    assert [item[0] for item in hub.pushes] == ["pxmx-spoke", "cs-spoke"]
    assert all(item[1] == "SET_AGENT_CONFIG" for item in hub.pushes)
    assert [
        item[2]["config"]["remote_usb_revision"] for item in hub.pushes
    ] == [1, 1]


def test_pair_discovery_does_not_query_or_depend_on_other_tenant_spokes(monkeypatch):
    """A failing unrelated spoke cannot deny a tenant's valid USB pairing."""
    hub = _Hub()
    client = _client(monkeypatch, hub)

    response = client.post("/api/pxmx/remote-usb/pair", json=_pair_body())

    assert response.status_code == 200
    assert hub.scoped_spoke_queries == ["acme", "acme"]
    assert hub.queried_spokes
    assert "other-tenant-spoke" not in hub.queried_spokes


def test_remote_usb_roster_queries_only_tenant_visible_spokes(monkeypatch):
    """The pairing form never refreshes GET_AGENTS from another tenant's spoke."""
    hub = _Hub()
    client = _client(monkeypatch, hub)

    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    assert hub.scoped_spoke_queries == ["acme"]
    assert set(hub.queried_spokes) == {"pxmx-spoke", "cs-spoke"}
    assert "other-tenant-spoke" not in hub.queried_spokes


def test_remote_usb_roster_keeps_missing_runtime_status_unreported(monkeypatch):
    """Do not synthesize a waiting status when an agent has no telemetry."""
    hub = _Hub()
    client = _client(monkeypatch, hub)

    async def roster(_hub, _tenant_id):
        """Return an agent with no runtime telemetry."""
        return {"agents": [{"agent_id": "exporter", "display_name": "USB exporter"}]}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", roster)
    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    assert response.json()["agents"][0]["remote_usb"]["runtime_status"] is None
    assert response.json()["agents"][0]["remote_usb"]["runtime_message"] == ""


@pytest.mark.parametrize("message, expected", [
    ("importer: usbip attach failed", "importer: usbip attach failed"),
    ("x" * 1100, "x" * 1000),
    ({"unexpected": "structure"}, ""),
    (None, ""),
])
def test_remote_usb_roster_returns_only_bounded_runtime_message(monkeypatch, message, expected):
    """Expose the scoped host diagnostic without forwarding arbitrary runtime data."""
    hub = _Hub()
    client = _client(monkeypatch, hub)

    async def roster(_hub, _tenant_id):
        """Return one visible host's runtime failure."""
        return {"agents": [{
            "agent_id": "importer",
            "remote_usb": {
                "status": "error", "message": message,
                "internal_state": {"not_for_browser": True},
            },
        }]}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", roster)
    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    runtime = response.json()["agents"][0]["remote_usb"]
    assert runtime["runtime_status"] == "error"
    assert runtime["runtime_message"] == expected
    assert "internal_state" not in runtime


def test_remote_usb_roster_uses_reported_runtime_and_hides_foreign_pair_details(monkeypatch):
    """Use scoped roster telemetry and suppress stale or unverifiable peer ownership."""
    hub = _Hub()
    config = hub.state.system_state["agent_config"]
    config["exporter"]["remote_usb"] = {
        "owner_tenant_id": "acme",
        "owner_spoke_id": "pxmx-spoke",
        "exporter": {
            "enabled": True,
            "address": "172.16.4.10",
            "paired_importers": [
                {"agent_id": "importer", "address": "172.16.4.11"},
                {"agent_id": "legacy", "address": "172.16.4.12"},
                {"agent_id": "unverified", "address": "172.16.4.13"},
            ],
        },
    }
    config["importer"]["remote_usb"] = {
        "owner_tenant_id": "shared",
        "owner_spoke_id": "cs-spoke",
        "importer": {"sources": [{"agent_id": "exporter", "address": "172.16.4.10"}]},
    }
    config["legacy"] = {
        "client_simulation": {"tenant_id": "acme", "tenant_pinned": True},
        "remote_usb": {"importer": {"sources": [
            {"agent_id": "exporter", "address": "172.16.4.10"},
        ]}},
    }
    config["unverified"] = {
        "client_simulation": {"tenant_id": "acme", "tenant_pinned": True},
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "unknown-spoke",
            "importer": {"sources": [
                {"agent_id": "exporter", "address": "172.16.4.10"},
            ]},
        },
    }
    config["offline-unverified"] = {
        "client_simulation": {"tenant_id": "acme", "tenant_pinned": True},
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "unknown-spoke",
            "exporter": {
                "enabled": True,
                "paired_importers": [
                    {"agent_id": "exporter", "address": "172.16.4.10"},
                ],
            },
        },
    }
    hub.agent_info["exporter"] = {
        "remote_usb": {"status": "waiting_for_devices", "exported": 0},
    }
    client = _client(monkeypatch, hub)

    async def roster(_hub, _tenant_id):
        """Return the tenant-scoped connected-agent telemetry."""
        return {"agents": [
            {
                "agent_id": "exporter", "spoke_id": "pxmx-spoke",
                "remote_usb": {"status": "active", "exported": 2, "imported": 0},
            },
            {
                "agent_id": "importer", "spoke_id": "cs-spoke",
                "remote_usb": {"status": "active", "exported": 0, "imported": 1},
            },
            {
                "agent_id": "legacy", "spoke_id": "cs-spoke",
                "remote_usb": {"status": "active", "exported": 0, "imported": 1},
            },
            {
                "agent_id": "unverified", "spoke_id": "unknown-spoke",
                "remote_usb": {"status": "active", "exported": 0, "imported": 1},
            },
        ], "offline_agents": [
            {
                "agent_id": "offline-unverified", "spoke_id": "unknown-spoke",
                "display_name": "Unverified offline peer", "offline": True,
            },
        ]}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", roster)
    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    agents = {item["agent_id"]: item for item in response.json()["agents"]}
    exporter = agents["exporter"]["remote_usb"]
    assert exporter["runtime_status"] == "active"
    assert exporter["exported"] == 2
    assert exporter["paired_importers"] == []
    assert exporter["paired_importer_ids"] == []
    for agent_id in ("importer", "legacy", "unverified"):
        config_view = agents[agent_id]["remote_usb"]
        assert config_view["exporter_enabled"] is False
        assert config_view["exporter_address"] == ""
        assert config_view["sources"] == []
        assert config_view["source_agent_ids"] == []
        assert config_view["importer_sources"] == 0
    assert "offline-unverified" not in agents


def test_remote_usb_roster_hides_pairing_after_parent_spoke_changes(monkeypatch):
    """Require a roster row's parent to match the saved pairing owner spoke."""
    hub = _Hub()
    config = hub.state.system_state["agent_config"]
    config["exporter"]["remote_usb"] = {
        "owner_tenant_id": "acme",
        "owner_spoke_id": "pxmx-spoke",
        "exporter": {
            "enabled": True,
            "address": "172.16.4.10",
            "paired_importers": [
                {"agent_id": "importer", "address": "172.16.4.11"},
            ],
        },
    }
    config["offline-moved"] = {
        "client_simulation": {
            "tenant_id": "acme", "tenant_pinned": True,
        },
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "pxmx-spoke",
            "exporter": {
                "enabled": True,
                "paired_importers": [
                    {"agent_id": "importer", "address": "172.16.4.12"},
                ],
            },
        },
    }
    client = _client(monkeypatch, hub)

    async def roster(_hub, _tenant_id):
        """Report the exporter at a different parent than its saved pairing."""
        return {
            "agents": [{"agent_id": "exporter", "spoke_id": "cs-spoke"}],
            "offline_agents": [
                {"agent_id": "offline-moved", "spoke_id": "cs-spoke", "offline": True},
            ],
        }

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", roster)
    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    agents = {item["agent_id"]: item for item in response.json()["agents"]}
    assert agents["exporter"]["remote_usb"]["exporter_enabled"] is False
    assert agents["exporter"]["remote_usb"]["exporter_address"] == ""
    assert agents["exporter"]["remote_usb"]["paired_importers"] == []
    assert "offline-moved" not in agents


def test_remote_usb_roster_keeps_verified_peers_missing_from_live_roster(monkeypatch):
    """Keep same-tenant offline peer rows available for display and unpairing."""
    hub = _Hub()
    config = hub.state.system_state["agent_config"]
    config["exporter"]["remote_usb"] = {
        "owner_tenant_id": "acme",
        "owner_spoke_id": "pxmx-spoke",
        "exporter": {
            "enabled": True,
            "address": "172.16.4.10",
            "paired_importers": [
                {"agent_id": "offline-importer", "address": "172.16.4.11"},
            ],
        },
    }
    config["offline-importer"] = {
        "client_simulation": {
            "tenant_id": "acme", "tenant_pinned": True,
        },
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "cs-spoke",
            "importer": {"sources": [
                {"agent_id": "exporter", "address": "172.16.4.10"},
            ]},
        },
    }
    config["importer-two"] = {
        "client_simulation": {
            "tenant_id": "acme", "tenant_pinned": True,
        },
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "cs-spoke",
            "importer": {"sources": [
                {"agent_id": "offline-exporter", "address": "172.16.4.12"},
            ]},
        },
    }
    config["offline-exporter"] = {
        "client_simulation": {
            "tenant_id": "acme", "tenant_pinned": True,
        },
        "remote_usb": {
            "owner_tenant_id": "acme",
            "owner_spoke_id": "pxmx-spoke",
            "exporter": {
                "enabled": True,
                "address": "172.16.4.12",
                "paired_importers": [
                    {"agent_id": "importer-two", "address": "172.16.4.13"},
                ],
            },
        },
    }
    client = _client(monkeypatch, hub)

    async def roster(_hub, _tenant_id):
        """Return live agents while both saved peers are disconnected."""
        return {"agents": [
            {
                "agent_id": "exporter", "spoke_id": "pxmx-spoke",
                "remote_usb": {"status": "active"},
            },
            {
                "agent_id": "importer-two", "spoke_id": "cs-spoke",
                "remote_usb": {"status": "active"},
            },
        ]}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", roster)
    response = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert response.status_code == 200
    agents = {item["agent_id"]: item for item in response.json()["agents"]}
    assert agents["offline-importer"]["offline"] is True
    assert agents["offline-importer"]["name"] == "Agent unavailable"
    assert agents["exporter"]["remote_usb"]["paired_importers"] == [
        {"agent_id": "offline-importer", "address": "172.16.4.11"},
    ]
    assert agents["importer-two"]["remote_usb"]["sources"] == [
        {"agent_id": "offline-exporter", "address": "172.16.4.12"},
    ]
    assert agents["importer-two"]["remote_usb"]["source_agent_ids"] == [
        "offline-exporter",
    ]
    assert agents["offline-exporter"]["remote_usb"]["runtime_status"] == "unavailable"
    assert agents["offline-exporter"]["remote_usb"]["paired_importers"] == [
        {"agent_id": "importer-two", "address": "172.16.4.13"},
    ]


def test_allowlist_refresh_uses_relay_alias_after_agent_guid_migration(monkeypatch):
    """Revocation pushes target the relay-visible name, not the GUID primary key."""
    import asyncio

    hub = _Hub()
    hub.agent_aliases = {
        "exporter": "exporter-guid",
        "importer": "importer-guid",
    }
    initial = hub.state.system_state["agent_config"]
    hub.state.system_state["agent_config"] = {
        hub._agent_primary_key(agent_id): config
        for agent_id, config in initial.items()
    }
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    hub.pushes.clear()
    hub.simulations_store.devices = []

    result = asyncio.run(pxmx.refresh_remote_usb_allowlist(hub, "acme"))

    assert [item["status"] for item in result] == ["acknowledged", "acknowledged"]
    assert {item[2]["agent_id"] for item in hub.pushes} == {"exporter", "importer"}


def test_pair_delivery_failure_restores_config_and_compensates_both_agents(monkeypatch):
    """A failed pair write restores hub state and clears any accepted peer update."""
    hub = _Hub()
    before = copy.deepcopy(hub.state.system_state["agent_config"])
    hub.fail_next_spoke = "cs-spoke"
    client = _client(monkeypatch, hub)

    response = client.post("/api/pxmx/remote-usb/pair", json=_pair_body())

    assert response.status_code == 502
    detail = response.json()["detail"]
    assert detail["status"] == "rolled_back"
    assert detail["delivery"]["importer"]["status"] == "failed"
    after = hub.state.system_state["agent_config"]
    for agent_id, previous in before.items():
        assert {k: v for k, v in after[agent_id].items() if k != "remote_usb_revision"} == previous
        assert after[agent_id]["remote_usb_revision"] == 2
    compensation = {item[0]: item[2]["config"] for item in hub.pushes[-2:]}
    assert compensation["pxmx-spoke"]["remote_usb"]["exporter"] == {
        "enabled": False,
        "address": "",
        "allowed_clients": [],
        "vidpids": [],
        "paired_importers": [],
    }
    assert compensation["cs-spoke"]["remote_usb"]["importer"] == {"sources": []}
    assert all(item["remote_usb_revision"] == 2 for item in compensation.values())


def test_unpair_disables_both_roles_on_the_saved_spokes(monkeypatch):
    """Unpair clears the exporter client and importer source via saved parents."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    response = client.post(
        "/api/pxmx/remote-usb/unpair",
        json={
            "tenant_id": "acme",
            "exporter_agent_id": "exporter",
            "importer_agent_id": "importer",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"
    configs = hub.state.system_state["agent_config"]
    assert configs["exporter"]["remote_usb"]["exporter"]["enabled"] is False
    assert configs["exporter"]["remote_usb"]["exporter"]["allowed_clients"] == []
    assert configs["importer"]["remote_usb"]["importer"]["sources"] == []
    assert [item[0] for item in hub.pushes[-2:]] == ["pxmx-spoke", "cs-spoke"]


def test_unpair_rejects_a_live_agent_moved_from_its_saved_parent(monkeypatch):
    """Do not revoke a saved pairing through a parent the agent no longer uses."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    before = copy.deepcopy(hub.state.system_state["agent_config"])
    push_count = len(hub.pushes)

    async def moved_agents(spoke_id, command, _payload, timeout=15.0):
        """Report the exporter at the importer's current parent."""
        assert command == "GET_AGENTS"
        agents = [] if spoke_id == "pxmx-spoke" else [
            {"agent_id": "exporter"},
            {"agent_id": "importer"},
        ]
        return {"payload": {"data": {"agents": agents}}}

    hub.request_response = moved_agents
    response = client.post(
        "/api/pxmx/remote-usb/unpair",
        json={
            "tenant_id": "acme",
            "exporter_agent_id": "exporter",
            "importer_agent_id": "importer",
        },
    )

    assert response.status_code == 409
    assert "moved from its saved USB/IP parent" in response.json()["detail"]
    assert len(hub.pushes) == push_count
    assert hub.state.system_state["agent_config"] == before


def test_unpair_delivery_failure_restores_the_original_pair(monkeypatch):
    """A failed unpair restores both persisted roles and re-pushes their prior state."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    before = copy.deepcopy(hub.state.system_state["agent_config"])
    hub.fail_next_spoke = "pxmx-spoke"

    response = client.post(
        "/api/pxmx/remote-usb/unpair",
        json={
            "tenant_id": "acme",
            "exporter_agent_id": "exporter",
            "importer_agent_id": "importer",
        },
    )

    assert response.status_code == 502
    assert response.json()["detail"]["status"] == "rolled_back"
    after = hub.state.system_state["agent_config"]
    for agent_id, previous in before.items():
        assert after[agent_id]["remote_usb"] == previous["remote_usb"]
        assert after[agent_id]["remote_usb_revision"] == 3
    compensation = {item[0]: item[2]["config"] for item in hub.pushes[-2:]}
    assert compensation["pxmx-spoke"]["remote_usb"]["exporter"]["paired_importers"] == [
        {"agent_id": "importer", "address": "172.16.4.20"},
    ]
    assert compensation["cs-spoke"]["remote_usb"]["importer"]["sources"] == [{
        "agent_id": "exporter",
        "address": "172.16.4.10",
        "vidpids": ["1234:abcd"],
    }]
    assert all(item["remote_usb_revision"] == 3 for item in compensation.values())


def test_allowlist_refresh_removes_revoked_devices_once(monkeypatch):
    """Certification changes push removals to both exact parents, idempotently."""
    import asyncio

    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    hub.simulations_store.devices = []
    result = asyncio.run(pxmx.refresh_remote_usb_allowlist(hub, "acme"))

    assert [item["status"] for item in result] == ["acknowledged", "acknowledged"]
    config = hub.state.system_state["agent_config"]
    assert config["exporter"]["remote_usb"]["exporter"]["vidpids"] == []
    assert config["importer"]["remote_usb"]["importer"]["sources"][0]["vidpids"] == []
    pushes = len(hub.pushes)
    assert asyncio.run(pxmx.refresh_remote_usb_allowlist(hub, "acme")) == []
    assert len(hub.pushes) == pushes


def test_allowlist_refresh_retries_failed_revocation(monkeypatch):
    """A failed certification push stays pending and retries on the next refresh."""
    import asyncio

    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200
    hub.simulations_store.devices = []
    hub.fail_next_spoke = "pxmx-spoke"

    result = asyncio.run(pxmx.refresh_remote_usb_allowlist(hub, "acme"))

    assert [item["status"] for item in result] == ["failed", "acknowledged"]
    exporter = hub.state.system_state["agent_config"]["exporter"]
    assert exporter["remote_usb"]["exporter"]["vidpids"] == ["1234:abcd"]
    assert exporter["remote_usb_revision"] == 2

    hub.pushes.clear()
    retry = asyncio.run(pxmx.refresh_remote_usb_allowlist(hub, "acme"))

    assert [item["status"] for item in retry] == ["acknowledged"]
    assert [item[0] for item in hub.pushes] == ["pxmx-spoke"]
    assert hub.pushes[0][2]["config"]["remote_usb_revision"] == 3
    assert hub.state.system_state["agent_config"]["exporter"][
        "remote_usb"]["exporter"]["vidpids"] == []


def test_pair_rejects_non_rfc1918_address_before_any_spoke_lookup(monkeypatch):
    """Public USB/IP endpoints cannot bypass the RFC1918 boundary."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    response = client.post(
        "/api/pxmx/remote-usb/pair",
        json=_pair_body(exporter_address="8.8.8.8"),
    )

    assert response.status_code == 400
    assert hub.pushes == []


def test_pair_rejects_a_tenant_not_selected_on_the_hub(monkeypatch):
    """A forged tenant id cannot bypass the hub's active tenant selection."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    response = client.post(
        "/api/pxmx/remote-usb/pair",
        json=_pair_body(tenant_id="other"),
    )

    assert response.status_code == 403
    assert hub.pushes == []


def test_tenant_admin_can_pair_only_within_their_session_tenant(monkeypatch):
    """Tenant admins may manage their own pair but cannot select another tenant."""
    session = {
        "user": {
            "permissions": {"role": "tenant_admin"},
            "tenant_id": "acme",
            "tenants": ["acme"],
        },
    }
    own_hub = _Hub()
    own_client = _client(monkeypatch, own_hub, admin=False, session=session)
    own_response = own_client.post("/api/pxmx/remote-usb/pair", json=_pair_body())
    assert own_response.status_code == 200
    assert own_response.json()["status"] == "acknowledged"

    other_hub = _Hub()
    other_client = _client(monkeypatch, other_hub, admin=False, session=session)
    other_response = other_client.post(
        "/api/pxmx/remote-usb/pair",
        json=_pair_body(tenant_id="other"),
    )
    assert other_response.status_code == 403
    assert other_hub.pushes == []


def test_saved_pair_stays_visible_and_unpairable_while_agents_are_offline(monkeypatch):
    """Persisted pair rows keep the unpair control available without live agents."""
    hub = _Hub()
    client = _client(monkeypatch, hub)
    assert client.post("/api/pxmx/remote-usb/pair", json=_pair_body()).status_code == 200

    async def offline_roster(_hub, _tenant_id):
        """Return persisted last-known agents, with no live roster."""
        return {
            "agents": [],
            "offline_agents": [
                {
                    "agent_id": "exporter", "spoke_id": "pxmx-spoke",
                    "display_name": "USB exporter", "offline": True,
                },
                {
                    "agent_id": "importer", "spoke_id": "cs-spoke",
                    "display_name": "CS importer", "offline": True,
                },
            ],
        }

    async def live_importer_lookup(spoke_id, command, _payload, timeout=15.0):
        """Return the connected importer without querying the offline exporter parent."""
        assert command == "GET_AGENTS"
        assert spoke_id == "cs-spoke"
        return {"payload": {"data": {"agents": [{"agent_id": "importer"}]}}}

    monkeypatch.setattr(pxmx, "pxmx_agents_payload", offline_roster)
    hub.connected_spokes = {"cs-spoke"}
    hub.request_response = live_importer_lookup
    listed = client.get("/api/pxmx/remote-usb?tenant_id=acme")

    assert listed.status_code == 200
    agents = {item["agent_id"]: item for item in listed.json()["agents"]}
    assert agents["exporter"]["offline"] is True
    assert agents["importer"]["offline"] is True
    assert agents["exporter"]["remote_usb"]["paired_importer_ids"] == ["importer"]
    assert agents["importer"]["remote_usb"]["source_agent_ids"] == ["exporter"]

    response = client.post(
        "/api/pxmx/remote-usb/unpair",
        json={
            "tenant_id": "acme",
            "exporter_agent_id": "exporter",
            "importer_agent_id": "importer",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"
    configs = hub.state.system_state["agent_config"]
    assert configs["exporter"]["remote_usb"]["exporter"]["enabled"] is False
    assert configs["importer"]["remote_usb"]["importer"]["sources"] == []


def test_pair_refuses_unpinned_agent_on_shared_parent(monkeypatch):
    """A shared spoke cannot supply tenant ownership by inference."""
    hub = _Hub()
    hub.state.system_state["module_metadata"]["pxmx-spoke"]["tenant_id"] = "shared"
    hub.state.system_state["agent_config"]["exporter"]["client_simulation"] = {
        "tenant_id": None, "tenant_pinned": False,
    }
    client = _client(monkeypatch, hub)
    response = client.post("/api/pxmx/remote-usb/pair", json=_pair_body())

    assert response.status_code == 409
    assert hub.pushes == []


def test_queued_pair_delivery_is_not_reported_as_acknowledged(monkeypatch):
    """Mailbox queuing is persisted but distinct from a spoke acknowledgement."""
    hub = _Hub()
    hub.fail_push = True
    client = _client(monkeypatch, hub)
    response = client.post("/api/pxmx/remote-usb/pair", json=_pair_body())

    assert response.status_code == 200
    assert response.json()["status"] == "saved_pending_delivery"
    assert all(
        item["status"] == "queued"
        for item in response.json()["delivery"].values()
    )
