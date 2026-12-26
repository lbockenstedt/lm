"""Monitoring (Zabbix) auto-config on the connect push.

1. ``push_config_to_spoke`` auto-configures a missing
   ``global_config["monitoring"]["url"]`` to the known endpoint
   (``LM_MONITORING_URL`` overrides) and persists it, so a fresh monitoring
   spoke comes up pointed at the fleet Zabbix server and every reconnect
   re-pushes the same URL.
2. An empty module config logs a warning instead of failing silently.

The hub-side method is exercised unbound
(``LabManagerHub.push_config_to_spoke(fakehub, ...)``) against a minimal
fake, like ``test_hub_url_push``.
"""
import logging
import sys

import pytest

# core/src on sys.path (for `import main`) via conftest.
import main as main_module  # noqa: E402,F401  (import side effects + lint anchor)
from main import LabManagerHub  # noqa: E402


class _FakeState:
    """Minimal state: a global_config dict + top-level merge on update."""
    def __init__(self, gc):
        self._gc = gc
        self.merged = []

    def get_global_config(self):
        """Return the global configuration."""
        return self._gc

    def update_global_config(self, patch):
        """Apply the same top-level merge as the real state manager."""
        self._gc.update(patch)
        self.merged.append(patch)


class _FakeHub:
    """Minimal hub for push_config_to_spoke: a hub secret, a global_config
    dict, one module type, and a recording send."""
    _primary_key = LabManagerHub._primary_key

    def __init__(self, gc, module_type="monitoring", spoke_id="monitoring-1"):
        self.key_manager = type("KM", (), {"hub_secrets": ["hubsecret"]})()
        self.state = _FakeState(gc)
        self.spoke_module_types = {spoke_id: module_type}
        self.spoke_id_alias = {}
        self.synthetic_spokes = set()
        self.sent = []

    def _is_role_subspoke(self, spoke_id):
        """No role sub-spokes here."""
        return False

    async def send_to_spoke(self, msg):
        """Record a sent message."""
        self.sent.append(msg)

    async def send_setup_to_spoke(self, msg):
        """Record a setup message."""
        self.sent.append(msg)


def _update_config_msgs(hub):
    """The UPDATE_CONFIG messages the push sent."""
    return [m for m in hub.sent if m.payload.type == "UPDATE_CONFIG"]


async def test_monitoring_push_auto_populates_missing_url():
    """A monitoring spoke with no url in global_config["monitoring"] gets the
    known endpoint pushed AND persisted (every later reconnect re-pushes it)."""
    hub = _FakeHub({})
    await LabManagerHub.push_config_to_spoke(hub, "monitoring-1")
    msgs = _update_config_msgs(hub)
    assert len(msgs) == 1
    assert msgs[0].payload.data == {"url": "https://zabbix.ext.orange-tme.com"}
    # Persisted into global_config so the WebUI / admin_ops see the URL.
    assert hub.state.get_global_config()["monitoring"]["url"] == \
        "https://zabbix.ext.orange-tme.com"
    assert hub.state.merged == [{"monitoring": {"url": "https://zabbix.ext.orange-tme.com"}}]


async def test_monitoring_push_auto_populates_url_less_section():
    """An existing-but-url-less monitoring section keeps its other keys."""
    hub = _FakeHub({"monitoring": {"token": "t", "verify_tls": True}})
    await LabManagerHub.push_config_to_spoke(hub, "monitoring-1")
    data = _update_config_msgs(hub)[0].payload.data
    assert data == {"token": "t", "verify_tls": True,
                    "url": "https://zabbix.ext.orange-tme.com"}


async def test_monitoring_push_never_overwrites_operator_url():
    """An operator-set url (and the rest of the section) is pushed unchanged
    and nothing is re-persisted."""
    current = {"url": "https://zbx.example.net", "token": "t"}
    hub = _FakeHub({"monitoring": dict(current)})
    await LabManagerHub.push_config_to_spoke(hub, "monitoring-1")
    assert _update_config_msgs(hub)[0].payload.data == current
    assert hub.state.merged == []


async def test_monitoring_push_env_override(monkeypatch):
    """LM_MONITORING_URL overrides the built-in default endpoint."""
    monkeypatch.setenv("LM_MONITORING_URL", "https://zbx.override.example")
    hub = _FakeHub({})
    await LabManagerHub.push_config_to_spoke(hub, "monitoring-1")
    assert _update_config_msgs(hub)[0].payload.data == {"url": "https://zbx.override.example"}


async def test_push_config_warns_when_module_config_empty(caplog):
    """A module whose global config section is empty logs a warning (the spoke
    comes up unconfigured) instead of failing silently."""
    with caplog.at_level(logging.WARNING, logger="Hub"):
        hub = _FakeHub({}, module_type="hypervisor", spoke_id="pxmx-1")
        await LabManagerHub.push_config_to_spoke(hub, "pxmx-1")
    assert _update_config_msgs(hub) == []
    assert any("pxmx" in r.getMessage() and "pxmx-1" in r.getMessage()
               for r in caplog.records if r.levelno == logging.WARNING)