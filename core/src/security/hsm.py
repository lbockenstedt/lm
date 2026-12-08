"""Opt-in envelope key custody; never exports a KEK or persists a plaintext DEK.

The versioned keyring is a boot dependency, outside encrypted hub state. RSA-OAEP
protects a small payload containing the DEK AND its hub/purpose/slot binding.
It is not a guest-root boundary: authorized unwrap returns key material to RAM.
"""
import base64
import hashlib
import json
import os
import re
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

_PURPOSE = "lm-hub-state"
_MAX_KEYS = 8
_MAX_BYTES = 32768


class HSMError(RuntimeError):
    """A custody, configuration or provider failure; messages contain no keys."""


def enabled() -> bool:
    """Return whether boot configuration explicitly selects HSM custody."""
    return bool(os.environ.get("LM_HSM_KEYRING", "").strip())


def validate_key_id(value: str) -> str:
    """Accept an HTTPS, exact-version key reference, never a secret endpoint."""
    from access import safe_external_url

    if not isinstance(value, str) or not safe_external_url(value):
        raise HSMError("An HTTPS versioned key URL is required")
    parts = urlsplit(value)
    try:
        port = parts.port
    except ValueError:
        raise HSMError("Invalid key URL port") from None
    if (parts.username or parts.password or port not in (None, 443)
            or parts.query or parts.fragment
            or not re.fullmatch(r"/keys/[A-Za-z0-9-]{1,127}/[a-fA-F0-9]{32}", parts.path)):
        raise HSMError("Use an exact key version URL: https://host/keys/name/version")
    return value


class AzureKeyWrapper:
    """Azure Key Vault / Managed HSM RSA-HSM adapter using managed identity only.

    Metadata GET plus unwrap are needed at boot. Wrap permission is needed only
    during explicit activation/KEK rewrapping. No secret-value API is used.
    """

    def __init__(self, key_id: str):
        """Validate hardware custody before constructing the crypto client."""
        self.key_id = validate_key_id(key_id)
        try:
            from azure.identity import ManagedIdentityCredential
            from azure.keyvault.keys import KeyClient
            from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
        except ImportError:
            raise HSMError("HSM support requires core/requirements-hsm.txt at installation") from None
        self.credential = ManagedIdentityCredential(
            client_id=os.environ.get("LM_HSM_CLIENT_ID") or None,
            connection_timeout=5, read_timeout=10, retry_total=1)
        self.client = None
        self.algorithm = KeyWrapAlgorithm.rsa_oaep_256
        parts = urlsplit(self.key_id)
        _, _, name, version = parts.path.split("/")
        try:
            with KeyClient(f"https://{parts.netloc}", self.credential,
                           connection_timeout=5, read_timeout=10, retry_total=1) as client:
                key = client.get_key(name, version)
            # Do not silently accept software, exportable or release-enabled keys.
            if (key.id != self.key_id or key.key_type != "RSA-HSM"
                    or key.properties.enabled is not True
                    or key.properties.exportable is True
                    or key.properties.release_policy is not None
                    or not key.key.n or len(key.key.n) * 8 < 3072):
                raise HSMError("Require an enabled, non-exportable RSA-HSM key of at least 3072 bits")
            self.client = CryptographyClient(
                self.key_id, self.credential, connection_timeout=5,
                read_timeout=10, retry_total=1)
        except Exception as exc:
            self.close()
            if isinstance(exc, HSMError):
                raise
            raise HSMError("HSM key metadata could not be verified; check identity, key policy and connectivity") from None

    def wrap(self, value: bytes) -> bytes:
        """Wrap only an explicit migration payload; never create a cloud key."""
        try:
            return self.client.wrap_key(self.algorithm, value).encrypted_key
        except Exception:
            raise HSMError("HSM wrap failed; check wrap permission and key availability") from None

    def unwrap(self, value: bytes) -> bytes:
        """Unwrap remotely; provider response bodies must not enter exceptions."""
        try:
            return self.client.unwrap_key(self.algorithm, value).key
        except Exception:
            raise HSMError("HSM unwrap failed; startup requires the designated key and identity") from None

    def close(self):
        """Release provider sockets without retaining plaintext payloads."""
        try:
            if self.client is not None:
                self.client.close()
        finally:
            self.credential.close()


def wrapper(provider: str, key_id: str):
    """Dispatch a key-operation adapter, independently of credential retrieval."""
    if provider != "azure-key-vault":
        raise HSMError("Unsupported HSM provider")
    return AzureKeyWrapper(key_id)


def validate_keyring(document: dict, context: str) -> dict:
    """Validate bounded public metadata before any network call or key use."""
    if (not isinstance(document, dict) or set(document) != {"version", "provider", "context", "keys"}
            or type(document["version"]) is not int or document["version"] != 1
            or not isinstance(context, str) or not re.fullmatch(r"[a-f0-9]{32}", context)
            or document["context"] != context or document["provider"] != "azure-key-vault"
            or not isinstance(document["keys"], list) or not 1 <= len(document["keys"]) <= _MAX_KEYS):
        raise HSMError("Invalid HSM keyring or hub context")
    for entry in document["keys"]:
        if (not isinstance(entry, dict) or set(entry) != {"key_id", "wrapped"}
                or not isinstance(entry["wrapped"], str) or len(entry["wrapped"]) > 2048):
            raise HSMError("Invalid HSM keyring entry")
        validate_key_id(entry["key_id"])
        try:
            ciphertext = base64.b64decode(entry["wrapped"], validate=True)
        except (ValueError, TypeError):
            raise HSMError("Invalid wrapped-key encoding") from None
        if not 384 <= len(ciphertext) <= 1024:
            raise HSMError("Invalid wrapped-key length")
    return document


def _binding(context: str, slot: int, key_id: str) -> dict:
    """Bind the unwrapped DEK to this hub, purpose, key version and chain slot."""
    return {"v": 1, "purpose": _PURPOSE, "hub": context, "slot": slot,
            "kek": hashlib.sha256(key_id.encode()).hexdigest()}


def unwrap_keyring(document: dict, context: str) -> list[str]:
    """Require every current/previous key to unwrap; never silently lose history."""
    validate_keyring(document, context)
    keys = []
    for slot, entry in enumerate(document["keys"]):
        client = wrapper(document["provider"], entry["key_id"])
        try:
            raw = client.unwrap(base64.b64decode(entry["wrapped"], validate=True))
            payload = json.loads(raw)
            expected = _binding(context, slot, entry["key_id"])
            if not isinstance(payload, dict) or set(payload) != set(expected) | {"dek"}:
                raise HSMError("Unwrapped key payload is invalid")
            if any(type(payload[k]) is not type(v) or payload[k] != v for k, v in expected.items()):
                raise HSMError("Unwrapped key context does not match this hub")
            key = payload["dek"]
            if not isinstance(key, str):
                raise HSMError("Unwrapped data key is invalid")
            Fernet(key.encode())
            keys.append(key)
        except (ValueError, TypeError, UnicodeError):
            raise HSMError("Unwrapped data key is invalid") from None
        finally:
            client.close()
    return keys


def wrap_keyring(keys: list[str], provider: str, key_id: str, context: str) -> dict:
    """Wrap existing data keys without rotating data or modifying cloud objects."""
    validate_key_id(key_id)
    if not 1 <= len(keys) <= _MAX_KEYS or not re.fullmatch(r"[a-f0-9]{32}", context):
        raise HSMError("Invalid data-key chain or hub context")
    document = {"version": 1, "provider": provider, "context": context, "keys": []}
    client = wrapper(provider, key_id)
    try:
        for slot, key in enumerate(keys):
            Fernet(key.encode())
            payload = {**_binding(context, slot, key_id), "dek": key}
            raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
            wrapped = client.wrap(raw)
            document["keys"].append({"key_id": key_id, "wrapped": base64.b64encode(wrapped).decode("ascii")})
    finally:
        client.close()
    # A successful wrap alone is insufficient evidence that the next boot works.
    if unwrap_keyring(document, context) != keys:
        raise HSMError("HSM round-trip verification failed")
    return document


def keyring_digest(document: dict) -> str:
    """Pin the complete keyring to trusted boot configuration, not mutable JSON."""
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def load_keyring(path: str, context: str, digest: str) -> tuple[dict, list[str]]:
    """Load a bounded, versioned keyring and resolve its keys, strictly at boot."""
    try:
        with open(path, "rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise HSMError("HSM keyring exceeds its size limit")
        document = json.loads(raw)
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or keyring_digest(document) != digest:
            raise HSMError("HSM keyring does not match trusted boot configuration")
        return validate_keyring(document, context), unwrap_keyring(document, context)
    except (OSError, ValueError, TypeError):
        raise HSMError("HSM keyring is unreadable or invalid; no raw-key fallback is permitted") from None
