"""Parent labels come from hub metadata, even without a visible spoke roster."""
import asyncio
from types import SimpleNamespace

from routes import pxmx


def _hub():
    """Provide one GUID-keyed bridge with an alias and a configured hostname."""
    async def request_response(*args, **kwargs):
        """Return live and pending agents with untrusted parent labels."""
        return {
            "agents": [{"agent_id": "host-one", "spoke_name": "wrong-parent"}],
            "pending_agents": [{"agent_id": "host-two", "spoke_name": "wrong-parent"}],
        }

    return SimpleNamespace(
        state=SimpleNamespace(
            system_state={
                "module_metadata": {
                    "bridge-guid": {
                        "display_name": "Proxmox Bridge",
                        "hostname": "bridge-host",
                    },
                },
                "agent_config": {},
            },
            is_agent_decommissioned=lambda value: False,
        ),
        heartbeat=SimpleNamespace(
            last_seen={},
            get_status=lambda key: SimpleNamespace(value="RED"),
        ),
        _primary_key=lambda value: "bridge-guid",
        _agent_primary_key=lambda value: value,
        get_spoke_events=lambda *args, **kwargs: [],
        request_response=request_response,
        agent_info={},
    )


def test_live_and_pending_rows_include_canonical_parent_name():
    """A filtered-out Shared bridge still has a human-readable parent label."""
    rows = asyncio.run(pxmx._aggregate_agents(_hub(), ["bridge-wire-name"]))
    for row in rows["agents"] + rows["pending_agents"]:
        assert row["spoke_id"] == "bridge-wire-name"
        assert row["spoke_name"] == "Proxmox Bridge"


def test_offline_row_preserves_parent_name_without_live_agent_info():
    """The persisted composite heartbeat is enough to recover the parent label."""
    hub = _hub()
    hub.heartbeat.last_seen = {"bridge-guid:host-one": 1000.0}
    hub.is_spoke_in_contact = lambda value: False
    rows = pxmx._offline_relay_agents(hub, set())
    assert len(rows) == 1
    assert rows[0]["spoke_id"] == "bridge-guid"
    assert rows[0]["spoke_name"] == "Proxmox Bridge"
