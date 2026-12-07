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
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".api-token-store-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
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
    if backend(hub) != expected_backend or expected_backend[0] == "local":
        raise RuntimeError("API token vault configuration changed")
    blob = _encode(data)
    _check_snapshot_size(expected_backend, blob)
    await cloud_vault.set_secret(hub, name, blob, confirm=False)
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

    def __init__(self, hub):
        """Bind storage to one hub data directory and current vault configuration."""
        self.hub = hub
        self.root = hub.state.data_dir
        self.pointer_path = os.path.join(self.root, "api_tokens_store.json")
        self.marker_path = os.path.join(self.root, "api_tokens_recovery.json")
        self.legacy_path = os.path.join(self.root, "api_tokens.json")
        self.binding = backend(hub)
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
        return os.path.join(self.root, f"api_tokens_{generation}.enc")

    async def _read_generation(self, generation):
        """Read the exact generation selected by the durable pointer."""
        if self.binding[0] == "local":
            state = await asyncio.to_thread(read_local, self._local_path(generation))
        else:
            state = await read_cloud(self.hub, self.binding, f"lm-api-tokens-{generation}")
        return _validate_snapshot(state)

    def _read_legacy(self):
        """Read the old plaintext-hash file only while migrating an unmarked store."""
        try:
            with open(self.legacy_path, encoding="utf-8") as handle:
                return _validate_snapshot(json.load(handle))
        except FileNotFoundError:
            return {"access": {}, "refresh": {}}

    def _remove_legacy(self):
        """Remove the legacy file only after the encrypted generation is durable."""
        try:
            os.unlink(self.legacy_path)
        except FileNotFoundError:
            return
        api_token_recovery._sync_directory(self.root)

    def _remove_old_local_generations(self):
        """Remove only obsolete encrypted generations after a committed pointer."""
        active = (f"api_tokens_{self.generation}.enc"
                  if self.binding[0] == "local" else None)
        removed = False
        for entry in os.scandir(self.root):
            if (entry.name != active and re.fullmatch(r"api_tokens_[0-9a-f]{32}\.enc", entry.name)
                    and entry.is_file(follow_symlinks=False)):
                os.unlink(entry.path)
                removed = True
        if removed:
            api_token_recovery._sync_directory(self.root)

    async def start(self):
        """Load or migrate state and complete any interrupted revocation first."""
        async with self.lock:
            self.ready = False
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
            try:
                await asyncio.to_thread(_validate_snapshot, state)
                if self.binding[0] != "local":
                    blob = await asyncio.to_thread(_encode, state)
                    _check_snapshot_size(self.binding, blob)
            except (Exception, asyncio.CancelledError):
                self.ready = True
                raise
            await _finish_write(self._commit(state, families))
            await _finish_write(asyncio.to_thread(self._remove_old_local_generations))
            self.ready = True

    async def _commit(self, state, families):
        """Journal the affected families, then publish and confirm a fresh generation."""
        operation = secrets.token_hex(16)
        await asyncio.to_thread(api_token_recovery.write, self.marker_path, operation, families)
        _validate_snapshot(state)
        if backend(self.hub) != self.binding:
            raise RuntimeError("API token vault configuration changed")
        if self.binding[0] == "local":
            await asyncio.to_thread(write_local, self._local_path(operation), state)
        else:
            await write_cloud(self.hub, self.binding, f"lm-api-tokens-{operation}", state)
        pointer = json.dumps({"backend": list(self.binding), "generation": operation})
        await asyncio.to_thread(_write_atomic, self.pointer_path, pointer)
        self.generation = operation
        await asyncio.to_thread(api_token_recovery.clear, self.marker_path, operation)
