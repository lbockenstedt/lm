"""Short-lived Royal SSH approval requests bound to an authenticated proxy."""

import asyncio
import copy
import logging
import re
import secrets
import time

import access
import cred_vault
from royal_config import config_version
from royal_inventory import device_address, tenant_device
from security.frame_crypto import encryption_enabled

logger = logging.getLogger("RoyalBroker")
_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{32}\Z")
_REQUEST_TTL = 90
_MAX_REQUESTS = 512
_MAX_PER_PROXY = 16
_INSPECTION_TTL = 120
_MAX_INSPECTIONS = 32


class RoyalBroker:
    """Keep pending approvals in memory and invalidate them on any binding change."""

    def __init__(self, hub):
        """Create an empty registry owned by this hub process."""
        self.hub = hub
        self.requests = {}
        self.device_bindings = {}
        self.inspections = {}
        self.restore_pending = False
        self.frozen_tenants = set()
        self.active_approvals = {}
        self.settings_locks = {}

    def settings_lock(self, tenant):
        """Serialize settings mutations for each tenant."""
        return self.settings_locks.setdefault(tenant, asyncio.Lock())

    async def drain_approvals(self, tenant, timeout):
        """Wait for tracked approval tasks without cancelling their sends."""
        tasks = set(self.active_approvals.get(tenant, ()))
        if not tasks:
            return True
        _, pending = await asyncio.wait(tasks, timeout=timeout)
        return not pending

    def clear_inspections(self, tenant=None):
        """Invalidate pending administrative inspections for one tenant or all tenants."""
        for token, inspection in list(self.inspections.items()):
            if tenant is None or inspection["tenant"] == tenant:
                del self.inspections[token]

    def inspect_bindings(self, tenant, config, session):
        """Capture a bounded, single-use snapshot of the records an administrator inspects."""
        if self.restore_pending or tenant in self.frozen_tenants:
            raise ValueError("Royal settings or backup restore is in progress")
        for token, inspection in list(self.inspections.items()):
            if inspection["expires"] <= time.monotonic():
                del self.inspections[token]
        if len(self.inspections) >= _MAX_INSPECTIONS:
            raise ValueError("too many pending binding inspections")
        record = (self.hub.state.tenant_state or {}).get("tenants", {}).get(tenant)
        if not isinstance(record, dict):
            raise ValueError("tenant no longer exists")  # noqa: TRY004
        approved = self.prepare_bindings(tenant, config)
        token = secrets.token_urlsafe(32)
        self.inspections[token] = {
            "tenant": tenant, "tenant_record": record, "session": session,
            "current_version": config_version(tenant, record.get("royal_sync") or {}),
            "config_version": config_version(tenant, config), "approved": approved,
            "snapshot": copy.deepcopy(approved), "expires": time.monotonic() + _INSPECTION_TTL,
        }
        return token, approved

    def consume_inspection(self, token, tenant, config, session):
        """Consume an inspection only if the inspected records and configuration remain unchanged."""
        if not isinstance(token, str):
            return None
        inspection = self.inspections.pop(token, None)
        record = (self.hub.state.tenant_state or {}).get("tenants", {}).get(tenant)
        if (self.restore_pending or not inspection or inspection["tenant"] != tenant
                or inspection["session"] is not session or inspection["tenant_record"] is not record
                or inspection["expires"] <= time.monotonic()
                or inspection["current_version"] != config_version(tenant, record.get("royal_sync") or {})
                or inspection["config_version"] != config_version(tenant, config)):
            return None
        approved = inspection["approved"]
        users = (self.hub.state.system_state or {}).get("users", {}) or {}
        if any(tenant_device(self.hub, tenant, key) is not value
               for key, value in approved["devices"].items()):
            return None
        if any(users.get(key) is not value for key, value in approved["users"].items()):
            return None
        if approved != inspection["snapshot"]:
            return None
        return approved

    def prepare_bindings(self, tenant, config):
        """Capture the exact current records approved by a global administrator."""
        approved = {}
        for binding in config.get("device_bindings", []):
            device_id = binding["device_id"]
            device = tenant_device(self.hub, tenant, device_id)
            ref = device.get("vault_credential") if device else None
            if (not device or not isinstance(ref, dict) or ref.get("bucket") != tenant
                    or binding["address"] != device_address(device)
                    or binding["vault_credential"] != ref or device_id in approved):
                raise ValueError("device binding does not match the current tenant device")
            approved[device_id] = device
        users = (self.hub.state.system_state or {}).get("users", {}) or {}
        approved_users = {}
        for client in config.get("authorized_clients", []):
            user_id = client["user_id"]
            user = users.get(user_id)
            if not isinstance(user, dict):
                raise ValueError("authorized client user does not exist")  # noqa: TRY004
            approved_users[user_id] = user
        return {"devices": approved, "users": approved_users}

    def set_bindings(self, tenant, config, approved):
        """Bind approval to this process's exact records and current configuration."""
        self.device_bindings[tenant] = (config_version(tenant, config), approved)

    def _approved_device_binding(self, tenant, device):
        """Reject changed configuration, replaced records and unapproved destinations."""
        record = (self.hub.state.tenant_state or {}).get("tenants", {}).get(tenant)
        config = record.get("royal_sync") if isinstance(record, dict) else None
        current = self.device_bindings.get(tenant)
        bindings = config.get("device_bindings") if isinstance(config, dict) else None
        if (not isinstance(config, dict) or not isinstance(device, dict)
                or not isinstance(bindings, list) or not current
                or current[0] != config_version(tenant, config)
                or current[1]["devices"].get(device.get("id")) is not device):
            return False
        matches = [item for item in bindings
                   if isinstance(item, dict) and item.get("device_id") == device.get("id")]
        ref = device.get("vault_credential")
        return bool(
            len(matches) == 1 and isinstance(ref, dict) and ref.get("bucket") == tenant
            and matches[0].get("address") == device_address(device)
            and matches[0].get("vault_credential") == ref
        )

    def _approved_user(self, tenant, actor):
        """Reject deleted, recreated or non-approved user records."""
        current = self.device_bindings.get(tenant)
        users = (self.hub.state.system_state or {}).get("users", {}) or {}
        return bool(current and actor and current[1]["users"].get(actor) is users.get(actor)
                    and actor in current[1]["users"])

    def _live(self, request):
        """Recheck the proxy, tenant opt-in, device and authenticated connection."""
        hub = self.hub
        pk = request["proxy"]
        tenant = request["tenant"]
        tenants = (hub.state.tenant_state or {}).get("tenants", {}) or {}
        tenant_record = tenants.get(tenant)
        config = tenant_record.get("royal_sync") if isinstance(tenant_record, dict) else None
        return bool(
            request["expires"] > time.monotonic()
            and tenant not in self.frozen_tenants
            and isinstance(config, dict) and config.get("enabled") is True
            and request["config_version"] == config_version(tenant, config)
            and not access.tenant_is_shared(tenant)
            and access.same_tenant(hub.state.get_spoke_tenant(pk), tenant)
            and hub.spoke_module_types.get(pk) == "proxy"
            and hub.approved_modules.get(pk) is True
            and hub.spoke_authenticated.get(pk) is True
            and hub.active_connections.get(pk) is request["socket"]
            and hub.spoke_enc_capable.get(pk) is True
            and encryption_enabled()
            and tenant_device(hub, tenant, request["device"]) is not None
        )

    def _prune(self):
        """Remove expired requests without touching live requests."""
        now = time.monotonic()
        for challenge, request in list(self.requests.items()):
            if request["expires"] <= now:
                del self.requests[challenge]

    def begin(self, conn, data):
        """Accept a bounded request only from its live, tenant-bound proxy."""
        if not isinstance(data, dict):
            return False
        challenge = data.get("challenge")
        device_id = data.get("device_id")
        version = data.get("config_version")
        fingerprint = data.get("client_fingerprint")
        if (not isinstance(challenge, str) or not _CHALLENGE.fullmatch(challenge)
                or not isinstance(device_id, str) or not device_id or len(device_id) > 256
                or not isinstance(fingerprint, str)
                or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint)
                or not isinstance(version, str) or not re.fullmatch(r"[a-f0-9]{64}", version)):
            return False
        pk = conn.pk
        tenant = self.hub.state.get_spoke_tenant(pk)
        if not isinstance(tenant, str) or not tenant.strip():
            return False
        record = (self.hub.state.tenant_state or {}).get("tenants", {}).get(tenant)
        config = record.get("royal_sync") if isinstance(record, dict) else None
        clients = config.get("authorized_clients") if isinstance(config, dict) else None
        if not isinstance(clients, list):
            return False
        matches = [item for item in clients if isinstance(item, dict)
                   and item.get("fingerprint") == fingerprint]
        if len(matches) != 1 or not isinstance(matches[0].get("user_id"), str):
            return False
        self._prune()
        if (challenge in self.requests or len(self.requests) >= _MAX_REQUESTS
                or sum(r["proxy"] == pk for r in self.requests.values()) >= _MAX_PER_PROXY):
            return False
        request = {
            "proxy": pk, "tenant": tenant, "device": device_id,
            "actor": matches[0]["user_id"], "client_fingerprint": fingerprint,
            "config_version": version,
            "socket": conn.websocket, "expires": time.monotonic() + _REQUEST_TTL,
        }
        if not self._live(request):
            return False
        self.requests[challenge] = request
        return True

    def peek(self, challenge):
        """Return a live request, dropping expired or invalidated bindings."""
        if not isinstance(challenge, str) or not _CHALLENGE.fullmatch(challenge):
            return None
        request = self.requests.get(challenge)
        if request is not None and not self._live(request):
            self.requests.pop(challenge, None)
            return None
        return request

    def consume(self, challenge, expected):
        """Consume exactly the live request the approver inspected."""
        if self.peek(challenge) is not expected or expected is None:
            return False
        del self.requests[challenge]
        return True

    async def approve(self, challenge, request, authorized, actor):
        """Consume an approval and deliver only the bound device's vault login."""
        if not request or request["tenant"] in self.frozen_tenants:
            return False
        tenant = request["tenant"]
        cancelled = False

        def still_authorized():
            """Do not begin a new delivery after the browser request is cancelled."""
            return not cancelled and authorized()

        task = asyncio.create_task(self._approve(challenge, request, still_authorized, actor))
        self.active_approvals.setdefault(tenant, set()).add(task)

        def finished(done):
            """Keep a cancelled caller's work tracked until its send has ended."""
            self.active_approvals[tenant].discard(done)
            if not self.active_approvals[tenant]:
                del self.active_approvals[tenant]
            if not done.cancelled() and done.exception() is not None:
                logger.error("Royal SSH approval task failed (%s)", type(done.exception()).__name__)

        task.add_done_callback(finished)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
            raise

    async def _approve(self, challenge, request, authorized, actor):
        """Revalidate and deliver a credential while the approval is tracked."""
        if (not request or actor != request["actor"]
                or not self._approved_user(request["tenant"], actor)
                or not authorized() or not self.consume(challenge, request)):
            return False
        hub = self.hub
        device = tenant_device(hub, request["tenant"], request["device"])
        ref = device.get("vault_credential") if device else None
        address = device_address(device) if device else ""
        # Vault bucket names are provider keys, not normalized tenant identities.
        if (not self._approved_device_binding(request["tenant"], device)
                or not isinstance(ref, dict) or ref.get("bucket") != request["tenant"]
                or not isinstance(ref.get("name"), str) or not ref["name"].strip() or not address):
            logger.warning("Royal SSH approval has no usable tenant vault login")
            return False
        reference = dict(ref)
        try:
            value = await cred_vault.automation_get(hub, reference["bucket"], reference["name"])
        except Exception as exc:  # noqa: BLE001 - avoid exposing vendor or vault details
            logger.warning("Royal SSH vault lookup failed (%s)", type(exc).__name__)
            return False
        current = tenant_device(hub, request["tenant"], request["device"])
        if (not authorized() or not self._approved_user(request["tenant"], actor)
                or not self._live(request) or not current
                or not self._approved_device_binding(request["tenant"], current)
                or current.get("vault_credential") != reference or device_address(current) != address):
            logger.warning("Royal SSH approval invalidated before delivery")
            return False
        if not isinstance(value, dict):
            return False
        username = value.get("username") or value.get("user") or current.get("username")
        password = value.get("password")
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
            logger.warning("Royal SSH vault entry does not contain a login")
            return False
        try:
            reply = await hub.request_response(request["proxy"], "ROYAL_SSH_CREDENTIAL", {
                "challenge": challenge, "address": address,
                "username": username.strip(), "password": password,
            }, timeout=10)
        except Exception as exc:  # noqa: BLE001 - never echo secret-bearing send errors
            logger.warning("Royal SSH delivery failed (%s)", type(exc).__name__)
            return False
        reply = access.unwrap_spoke(reply)
        if not isinstance(reply, dict) or reply.get("status") != "SUCCESS":
            logger.warning("Royal SSH proxy did not acknowledge credential delivery")
            return False
        logger.info("Royal SSH approved user=%s tenant=%s device=%s proxy=%s",
                    actor, request["tenant"], request["device"], request["proxy"])
        return True


def broker_for(hub):
    """Return the single in-memory registry for this hub."""
    broker = getattr(hub, "_royal_broker", None)
    if broker is None:
        broker = hub._royal_broker = RoyalBroker(hub)
    return broker
