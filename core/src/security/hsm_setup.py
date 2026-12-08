"""Prepare and commit HSM boot configuration without changing any data key.

Provider operations and disk preparation run before reauthorization. The only
cutover is the atomic .env replacement; failure before it leaves old boot config
and ciphertext intact. Old backups and external environment sources are never
deleted automatically.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import uuid
import zlib

from cryptography.fernet import InvalidToken, MultiFernet

from security.encryption import hub_encryption
from security.hsm import HSMError, keyring_digest, wrap_keyring
from self_backup import _env_candidates

_RAW = {"LM_FERNET_KEY", "LM_FERNET_KEY_PREVIOUS", "LM_FERNET_KEY_KV_SECRET"}
_BOOT = {"LM_HSM_KEYRING", "LM_HSM_CONTEXT", "LM_HSM_KEYRING_SHA256"}
_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_SCAN_NODES = 1_000_000


def _scan_dependencies(roots, decryptor, legacy):
    """Refuse nested legacy keys and unverified remote hub-key ciphertext."""
    pending = [(value, 0) for value in roots]
    nodes = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if depth > 64 or nodes > _MAX_SCAN_NODES:
            raise HSMError("HSM dependency scan limit reached; activation cannot verify all stores")
        if isinstance(value, dict):
            # Missing store means cloud-backed for old hub-mode credentials.
            if (value.get("kv_name") and value.get("mode") != "psk"
                    and (value.get("store") == "kv"
                         or value.get("mode") == "hub" and "store" not in value)):
                raise HSMError("Unverified remote hub-key ciphertext blocks initial HSM activation")
            if ("generation" in value and "backend" in value
                    and value["backend"] != ["local", ""]):
                raise HSMError("Unverified remote API token store blocks initial HSM activation")
            pending.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            pending.extend((child, depth + 1) for child in value)
        elif isinstance(value, bytes):
            # Token snapshots compress JSON before encrypting it.
            if len(value) > _MAX_SCAN_BYTES:
                raise HSMError("HSM dependency scan byte limit reached")
            try:
                decoder = zlib.decompressobj()
                decoded = decoder.decompress(value, _MAX_SCAN_BYTES + 1)
            except zlib.error:
                decoded = value
            else:
                if len(decoded) > _MAX_SCAN_BYTES or decoder.unconsumed_tail or not decoder.eof:
                    raise HSMError("HSM dependency scan cannot verify compressed state")
            try:
                pending.append((json.loads(decoded), depth + 1))
            except (ValueError, UnicodeError):
                # hub_secret_store and SMTP encrypt raw secret strings, not JSON.
                # Strongly authenticated opaque values retain their decrypt key;
                # embedded token-like text is not another application decrypt.
                if decoded.startswith(b"gAAAA"):
                    pending.append((decoded.decode("ascii", errors="replace"), depth + 1))
        elif isinstance(value, str) and re.fullmatch(r"gAAAA[A-Za-z0-9_-]+={0,2}", value):
            try:
                decoded = decryptor.decrypt(value.encode("ascii"))
            except InvalidToken:
                try:
                    legacy.decrypt(value.encode("ascii"))
                except InvalidToken:
                    continue  # PSK ciphertext and unrelated strings are not hub-key dependencies.
                raise HSMError("Migrate nested legacy ciphertext before initial HSM activation") from None
            pending.append((decoded, depth + 1))


def _initial_dependencies(hub, decryptor, documents):
    """Inspect live state and active local stores, never backups or history trees."""
    legacy = hub_encryption._legacy_fernet
    if hub_encryption.hsm_keyring is not None or legacy is None:
        return  # KEK rewrap removes no decrypt key.
    roots = documents + [hub.state.system_state, getattr(hub.state, "tenant_state", {})]
    # Config/identity stores are top-level. Tenant shards and cache/ are derived
    # data, deliberately excluded along with backup/history subdirectories.
    directories = {hub.state.data_dir, os.path.dirname(hub.key_manager.storage_path)}
    mailbox = getattr(hub, "mailbox", None)
    if mailbox is not None:
        directories.add(os.path.dirname(mailbox._path))
    for directory in directories:
        for path in Path(directory).iterdir():
            if not path.is_file() or path.suffix not in {".json", ".enc"}:
                continue
            with path.open("rb") as stream:
                raw = stream.read(_MAX_SCAN_BYTES + 1)
            if len(raw) > _MAX_SCAN_BYTES:
                raise HSMError("HSM dependency scan byte limit reached")
            # Plain pointers/config can contain references to remote ciphertext.
            try:
                roots.append(json.loads(raw))
            except (ValueError, UnicodeError):
                try:
                    token = raw.decode("ascii").strip()
                except UnicodeError:
                    raise HSMError("Cannot inspect a local HSM dependency store") from None
                if not re.fullmatch(r"gAAAA[A-Za-z0-9_-]+={0,2}", token):
                    raise HSMError("Cannot inspect a local HSM dependency store") from None
                roots.append(token)
    _scan_dependencies(roots, decryptor, legacy)


def _stage(directory: str, content: bytes) -> str:
    """Write private, flushed staging bytes on the destination filesystem."""
    fd, path = tempfile.mkstemp(prefix=".hsm-stage-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return path
    except Exception:
        os.unlink(path)
        raise


def _preflight(hub):
    """Refuse activation if existing critical stores still require weak keys."""
    decryptor = MultiFernet([hub_encryption.fernet] + hub_encryption._previous_fernets)
    state = hub.state
    manager = hub.key_manager
    paths = [state.system_path, state.tenants_path, manager.storage_path,
             manager.hub_secret_path, manager.recovery_root_path]
    paths.append(os.path.join(state.data_dir, "simulations_store.json"))
    documents = []
    for path in paths:
        if not os.path.isfile(path):
            continue
        try:
            documents.append(decryptor.decrypt(Path(path).read_bytes()))
        except InvalidToken:
            raise HSMError("Migrate plaintext/legacy critical stores to current data keys before HSM activation") from None
    _initial_dependencies(hub, decryptor, documents)


def prepare(hub, provider: str, key_id: str) -> dict:
    """Round-trip all DEKs and stage wrapped recovery/config files, not raw keys."""
    _preflight(hub)
    env_path = next((p for p in _env_candidates() if os.path.isfile(p)), None)
    if not env_path:
        raise HSMError("Cannot locate this hub's boot .env file")
    # Keep generated boot assignments portable to both systemd and shell loaders.
    directory = os.path.dirname(os.path.abspath(env_path))
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", directory):
        raise HSMError("HSM boot configuration requires an env directory without shell metacharacters")
    before = Path(env_path).read_bytes()
    current = hub_encryption.hsm_keyring
    context = current["context"] if current else uuid.uuid4().hex
    keys = [hub_encryption.primary_key()] + hub_encryption._previous_key_strs
    document = wrap_keyring(keys, provider, key_id, context)
    target = os.path.join(directory, f".hsm-keyring-{uuid.uuid4().hex}.json")
    updates = {"LM_HSM_KEYRING": target, "LM_HSM_CONTEXT": context,
               "LM_HSM_KEYRING_SHA256": keyring_digest(document)}
    lines = []
    for line in before.decode().splitlines():
        match = _ASSIGNMENT.match(line)
        if not match or match[1] not in _RAW | _BOOT:
            lines.append(line)
    lines.extend(f"{key}={value}" for key, value in updates.items())
    return {"hub": hub, "document": document, "updates": updates, "env_path": env_path,
            "before": hashlib.sha256(before).hexdigest(), "target": target,
            "ring_bytes": json.dumps(document, sort_keys=True).encode(),
            "env_bytes": ("\n".join(lines) + "\n").encode(), "staged": []}


def discard(plan: dict):
    """Remove only unpublished staging files owned by this activation."""
    for path in plan["staged"]:
        if os.path.exists(path):
            os.unlink(path)


def commit(plan: dict, authorize):
    """Recheck boot config and caller immediately before the atomic cutover."""
    try:
        # Preparation has no writes, so a cancelled provider request cannot leave
        # an orphaned env copy. Stage only inside this serialized commit.
        authorize()
        _preflight(plan["hub"])
        directory = os.path.dirname(plan["target"])
        plan["staged"].append(_stage(directory, plan["ring_bytes"]))
        plan["staged"].append(_stage(directory, plan["env_bytes"]))
        before = Path(plan["env_path"]).read_bytes()
        if hashlib.sha256(before).hexdigest() != plan["before"]:
            raise HSMError("Boot configuration changed concurrently; test and retry activation")
        authorize()
        os.replace(plan["staged"][0], plan["target"])
        try:
            os.replace(plan["staged"][1], plan["env_path"])
        except OSError:
            # A cleanup failure can only leave an unreferenced keyring file.
            os.unlink(plan["target"])
            raise
        # Ciphertext and DEKs are unchanged. Block raw exports immediately rather
        # than waiting for restart; other consumers keep the same Fernet object.
        os.environ.update(plan["updates"])
        hub_encryption.hsm_keyring = plan["document"]
        hub_encryption._legacy_fernet = None
        hub_encryption._decrypt_chain = [hub_encryption.fernet] + hub_encryption._previous_fernets
        for name in _RAW:
            os.environ.pop(name, None)
    finally:
        discard(plan)
