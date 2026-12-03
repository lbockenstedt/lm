"""Remote USB uses the same merged certification list as Client-Sim."""

import asyncio

from simulations.helpers import effective_usb_vidpids


class _Store:
    """Small store fake for the global and per-tenant certified lists."""

    async def get_global_usb_vidpids(self):
        """Return the platform-approved devices."""
        return [
            {"vidpid": "0BDA:8176", "type": "wireless", "label": "Global"},
            {"vidpid": "1234:abcd", "type": "wired"},
        ]

    async def get_hub_config(self, tenant_id):
        """Return tenant-specific certification config."""
        assert tenant_id == "acme"
        return {"hub_config": {"usb_vidpids": [
            {"vidpid": "1234:ABCD", "label": "Duplicate"},
            {"vidpid": "abcd:1234", "type": "storage"},
        ]}}


def test_effective_usb_allowlist_merges_global_and_tenant_without_duplicates():
    """Global entries take precedence and tenant-only approvals are retained."""
    result = asyncio.run(effective_usb_vidpids(_Store(), "acme"))
    assert result == [
        {"vidpid": "0bda:8176", "type": "wireless", "label": "Global"},
        {"vidpid": "1234:abcd", "type": "wired", "label": "1234:abcd"},
        {"vidpid": "abcd:1234", "type": "storage", "label": "abcd:1234"},
    ]
