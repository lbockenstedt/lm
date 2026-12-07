"""Strict encrypted storage primitives for API-token hash state."""

import asyncio
import hmac
import json
import math
import os
import re
import secrets
import tempfile
import zlib

import api_token_recovery
import cloud_vault
from security.encryption import hub_encryption


_VAULT_SECRET_LIMIT = 25 * 1024


def backend(hub):
    """Identify the configured vault, failing closed on incomplete configuration."""
    # Bind persisted generations to the selected provider and its identity.
    config = hub.state.system_state.get("global_config", {}) or {}
    azure = config.get("key_vault", {}) or {}
    oci = config.get("oci_vault", {}) or {}
    if azure.get("enabled") and oci.get("enabled"):
        raise RuntimeError("multiple API token vaults are enabled")
    provider = cloud_vault.active_provider(hub)
    if provider == "azure":
        identity = str(azure.get("vault_url") or "").strip().rstrip("/")
    elif provider == "oci":
        vault_id = str(oci.get("vault_id") or "").strip()
        region = str(oci.get("region") or "").strip()
        identity = f"{region}:{vault_id}" if region and vault_id else ""
    elif provider is None:
        return ("local", "")
    else:
        raise RuntimeError("unsupported API token vault provider")
    if not identity:
        raise RuntimeError("enabled API token vault is not configured")
    return (provider, identity)


def _encode(data):
    """Encrypt a JSON snapshot containing token hashes, never raw tokens."""
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return hub_encryption.encrypt_bytes(zlib.compress(raw)).decode("ascii")


def _check_snapshot_size(binding, blob):
    """Reject snapshots that exceed the configured vault's secret size limit."""
    size = len(blob.encode("ascii"))
    if binding[0] == "oci":
        size = 4 * ((size + 2) // 3)
    if binding[0] != "local" and size > _VAULT_SECRET_LIMIT:
        raise ValueError("API token state exceeds the vault secret size limit")


def _decode(blob):
    """Authenticate and decode an encrypted token snapshot."""
    data = json.loads(zlib.decompress(hub_encryption.decrypt_bytes(blob.encode("ascii"))))
    if not isinstance(data, dict):
        raise ValueError("invalid API token state")
    return data


def _write_atomic(path, blob):
    """Atomically publish private data and sync the directory entry."""
    # Flush file contents before publishing the replacement.
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".api-token-store-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        # Persist the directory entry before reporting success.
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def write_local(path, data):
    """Atomically store an encrypted snapshot and sync the directory entry."""
    _write_atomic(path, _encode(data))


def read_local(path):
    """Read an encrypted local snapshot; missing and corrupt data raise."""
    with open(path, encoding="ascii") as handle:
        return _decode(handle.read())


async def write_cloud(hub, expected_backend, name, data, *, attempts=8, delay=2.0):
    """Write and confirm the exact encrypted snapshot, never a merely readable old value."""
    # Reject backend changes and oversized snapshots before making a cloud write.
    if backend(hub) != expected_backend or expected_backend[0] == "local":
        raise RuntimeError("API token vault configuration changed")
    blob = _encode(data)
    _check_snapshot_size(expected_backend, blob)
    await cloud_vault.set_secret(hub, name, blob, confirm=False)
    # Eventual consistency may briefly return an older or missing value.
    for attempt in range(attempts):
        if backend(hub) != expected_backend:
            raise RuntimeError("API token vault configuration changed")
        observed = await cloud_vault.get_secret(hub, name)
        if backend(hub) != expected_backend:
            raise RuntimeError("API token vault configuration changed")
        if isinstance(observed, str) and hmac.compare_digest(observed, blob):
            return
        if attempt + 1 < attempts:
            await asyncio.sleep(delay)
    raise RuntimeError("API token vault write could not be confirmed")


async def read_cloud(hub, expected_backend, name):
    """Read a required vault snapshot without falling back to local storage."""
    if backend(hub) != expected_backend or expected_backend[0] == "local":
        raise RuntimeError("API token vault configuration changed")
    blob = await cloud_vault.get_secret(hub, name)
    if backend(hub) != expected_backend or not isinstance(blob, str) or not blob:
        raise RuntimeError("API token vault state unavailable")
    return _decode(blob)


def _validate_snapshot(data):
    """Reject malformed snapshots; never interpret corruption as an empty store."""
    # Validate both the key format and the family needed by recovery.
    if not isinstance(data, dict) or set(data) != {"access", "refresh"}:
        raise ValueError("invalid API token snapshot")
    for kind, records in data.items():
        if not isinstance(records, dict):
            raise ValueError("invalid API token snapshot")
        for token_hash, record in records.items():
            if (not isinstance(token_hash, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", token_hash)
                    or not isinstance(record, dict)
                    or not isinstance(record.get("family"), str)
                    or not re.fullmatch(r"[0-9a-f]{16}", record["family"])):
                raise ValueError("invalid API token snapshot")
            expiry = record.get("expires")
            if expiry is None:
                if kind != "access" or record.get("scope") != "llm" or "expires" not in record:
                    raise ValueError("invalid API token expiry")
            elif type(expiry) not in (int, float) or not math.isfinite(expiry):
                raise ValueError("invalid API token expiry")
    return data


async def _finish_write(coro):
    """Do not release the lifecycle lock while a cancelled write still runs."""
    task = asyncio.create_task(coro)
    cancelled = False
    while True:
        try:
            result = await asyncio.shield(task)
            break
        except asyncio.CancelledError:
            if task.cancelled():
                raise
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError
    return result


class DurableTokenStore:
    """Persist snapshots by immutable generation with an authoritative local pointer.

    A late cloud write can never overwrite a later generation. The pointer and
    recovery marker contain only storage and operation IDs, not token hashes.
    """

    def __init__(self, hub, *, llm_only=False, fixed_local=False):
        """Bind storage to one hub data directory and current vault configuration."""
        self.hub = hub
        self.root = hub.state.data_dir
        self.llm_only = llm_only
        self.fixed_local = fixed_local
        self.prefix = "llm_api_tokens" if llm_only else "api_tokens"
        self.cloud_prefix = "lm-llm-api-tokens" if llm_only else "lm-api-tokens"
        self.pointer_path = os.path.join(self.root, f"{self.prefix}_store.json")
        self.marker_path = os.path.join(self.root, f"{self.prefix}_recovery.json")
        self.legacy_path = None if llm_only else os.path.join(self.root, "api_tokens.json")
        self.binding = ("local", "") if fixed_local else backend(hub)
        self.ready = False
        self.lock = asyncio.Lock()
        self.generation = None

    def _pointer(self):
        """Read and strictly validate the non-secret generation pointer."""
        try:
            with open(self.pointer_path, encoding="utf-8") as handle:
                pointer = json.load(handle)
        except FileNotFoundError:
            return None
        if (not isinstance(pointer, dict) or set(pointer) != {"backend", "generation"}
                or pointer["backend"] != list(self.binding)
                or not isinstance(pointer["generation"], str)
                or not re.fullmatch(r"[0-9a-f]{32}", pointer["generation"])):
            raise RuntimeError("API token storage pointer invalid or backend changed")
        return pointer

    def _local_path(self, generation):
        """Name a private encrypted generation without using any token material."""
        return os.path.join(self.root, f"{self.prefix}_{generation}.enc")

    async def _read_generation(self, generation):
        """Read the exact generation selected by the durable pointer."""
        if self.binding[0] == "local":
            state = await asyncio.to_thread(read_local, self._local_path(generation))
        else:
            state = await read_cloud(self.hub, self.binding, f"{self.cloud_prefix}-{generation}")
        return self._validate(state)

    def _validate(self, state):
        """Reject regular API tokens in the separate LLM key store."""
        _validate_snapshot(state)
        if self.llm_only and (state["refresh"] or any(
                record.get("scope") != "llm" for record in state["access"].values())):
            raise ValueError("non-LLM token in LLM key store")
        if self.fixed_local and any(
                record.get("scope") == "llm" for record in state["access"].values()):
            raise ValueError("LLM key in regular token store")
        return state

    def _read_legacy(self):
        """Read the old plaintext-hash file only while migrating an unmarked store."""
        if self.legacy_path is None:
            return {"access": {}, "refresh": {}}
        try:
            with open(self.legacy_path, encoding="utf-8") as handle:
                return _validate_snapshot(json.load(handle))
        except FileNotFoundError:
            return {"access": {}, "refresh": {}}

    def _remove_legacy(self):
        """Remove the legacy file only after the encrypted generation is durable."""
        if self.legacy_path is None:
            return
        try:
            os.unlink(self.legacy_path)
        except FileNotFoundError:
            return
        api_token_recovery._sync_directory(self.root)

    def _remove_pointer(self):
        """Forget the selected generation after the revocation marker is durable."""
        try:
            os.unlink(self.pointer_path)
        except FileNotFoundError:
            return
        api_token_recovery._sync_directory(self.root)

    def _remove_old_local_generations(self):
        """Remove only obsolete encrypted generations after a committed pointer."""
        active = (f"{self.prefix}_{self.generation}.enc"
                  if self.binding[0] == "local" else None)
        removed = False
        for entry in os.scandir(self.root):
            if (entry.name != active and re.fullmatch(
                    rf"{self.prefix}_[0-9a-f]{{32}}\.enc", entry.name)
                    and entry.is_file(follow_symlinks=False)):
                os.unlink(entry.path)
                removed = True
        if removed:
            api_token_recovery._sync_directory(self.root)

    async def start(self):
        """Load or migrate state and complete any interrupted revocation first."""
        async with self.lock:
            self.ready = False
            # A recovery marker revokes families before any bearer can be accepted.
            pointer = await asyncio.to_thread(self._pointer)
            marker = await asyncio.to_thread(api_token_recovery.read, self.marker_path)
            state = (await self._read_generation(pointer["generation"]) if pointer
                     else await asyncio.to_thread(self._read_legacy))
            self.generation = pointer["generation"] if pointer else None
            if marker:
                families = set(marker["families"])
                for records in state.values():
                    for token_hash, record in list(records.items()):
                        if "*" in families or record["family"] in families:
                            del records[token_hash]
            if marker or not pointer:
                await _finish_write(self._commit(state, marker["families"] if marker else []))
            # Retire plaintext and stale local generations only after publication.
            await _finish_write(asyncio.to_thread(self._remove_legacy))
            await _finish_write(asyncio.to_thread(self._remove_old_local_generations))
            self.ready = True
            return state

    async def commit(self, state, families, expected_generation):
        """Publish only a snapshot derived from the current generation."""
        async with self.lock:
            if not self.ready:
                raise RuntimeError("API token store is not ready")
            if expected_generation != self.generation:
                raise RuntimeError("API token state changed concurrently")
            self.ready = False
            # A preflight failure leaves the existing generation usable.
            try:
                await asyncio.to_thread(self._validate, state)
                if self.binding[0] != "local":
                    blob = await asyncio.to_thread(_encode, state)
                    _check_snapshot_size(self.binding, blob)
            except (Exception, asyncio.CancelledError):
                self.ready = True
                raise
            # Once journaling begins, failure leaves the store closed for recovery.
            await _finish_write(self._commit(state, families))
            await _finish_write(asyncio.to_thread(self._remove_old_local_generations))
            self.ready = True

    async def reset_llm(self):
        """Discard all LLM keys without reading or deleting any old cloud secret."""
        if not self.llm_only:
            raise RuntimeError("only the LLM key store may be reset")
        async with self.lock:
            self.ready = False
            operation = secrets.token_hex(16)
            await _finish_write(asyncio.to_thread(
                api_token_recovery.write, self.marker_path, operation, ["*"]))
            await _finish_write(asyncio.to_thread(self._remove_pointer))
        return await self.start()

    async def _commit(self, state, families):
        """Journal the affected families, then publish and confirm a fresh generation."""
        operation = secrets.token_hex(16)
        await asyncio.to_thread(api_token_recovery.write, self.marker_path, operation, families)
        self._validate(state)
        if not self.fixed_local and backend(self.hub) != self.binding:
            raise RuntimeError("API token vault configuration changed")
        if self.binding[0] == "local":
            await asyncio.to_thread(write_local, self._local_path(operation), state)
        else:
            await write_cloud(self.hub, self.binding, f"{self.cloud_prefix}-{operation}", state)
        pointer = json.dumps({"backend": list(self.binding), "generation": operation})
        await asyncio.to_thread(_write_atomic, self.pointer_path, pointer)
        self.generation = operation
        await asyncio.to_thread(api_token_recovery.clear, self.marker_path, operation)
