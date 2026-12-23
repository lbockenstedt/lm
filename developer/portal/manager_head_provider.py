"""Unmounted read-only adapter for the authenticated manager IPC prototype."""

import asyncio

from developer.manager_ipc import ManagerClient, ManagerUnavailable

from .ab_head_gate import HeadSnapshot


class ManagerHeadProvider:
    """Translate a manager snapshot into the portal's owner-bound read contract."""

    def __init__(self, client: ManagerClient):
        if type(client) is not ManagerClient:
            raise TypeError("trusted manager client required")
        self._client = client

    async def get_snapshot(self, environment_id: str) -> HeadSnapshot:
        """Read only; cancellation cannot stop the underlying thread."""
        response = await asyncio.to_thread(
            self._client.call, {"op": "snapshot", "environment_id": environment_id})
        try:
            if set(response) != {"environment", "repository"}:
                raise ValueError
            record = response["environment"]
            if not isinstance(record, dict) or not isinstance(record.get("request"), dict):
                raise TypeError
            request = record["request"]
            return HeadSnapshot(
                record["id"], record["generation"], record["observation_version"],
                record["desired"], record["owner"], request["mode"], request["branch"],
                request["base_branch"], response["repository"], record.get("branch_creation"),
            )
        except (KeyError, TypeError, ValueError):
            raise ManagerUnavailable("Manager snapshot unavailable") from None
