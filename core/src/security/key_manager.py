"""Central authority for the Hub's cryptographic secrets.

Owns two distinct secret classes: the long-lived Hub root secret (used to prove
Hub identity to spokes during mutual challenge-authentication, with a 3-entry
rotation window to tolerate restores) and the per-spoke ``ManagedKey`` session
secrets (short/medium-term HMAC keys used to sign per-message traffic). Secrets
are persisted as encrypted JSON in the data directory; at-rest encryption is
delegated to ``encryption.py`` (``hub_encryption``).

Signing/verification primitives are delegated to ``signer.py`` (``MessageSigner``);
this module only selects which secret to feed it. The wire envelope that carries
the resulting signatures is defined in ``messaging/protocol.py``.
"""

# secrets mints the random tokens used as secrets.
import secrets
# hashlib/hmac compute and compare HMAC-SHA256 signatures.
import hashlib
import hmac
# time stamps key creation and expiry.
import time
# json serialises the secret stores before encryption.
import json
# os handles paths, directories and file permissions.
import os
# uuid mints unique key ids.
import uuid  # used by generate_first_secret / rotate_key to mint key_ids
import logging
# Type hints and the dataclass helpers for ManagedKey.
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
# MessageSigner does the actual sign/verify; hub_encryption encrypts files at rest.
from .signer import MessageSigner
from .encryption import hub_encryption

# Module-wide logger.
logger = logging.getLogger("KeyManager")

# One spoke session key with its id and lifetime.
@dataclass
class ManagedKey:
    """A spoke session secret plus its id, creation time and expiry time."""
    key_id: str
    secret: str
    created_at: float
    expires_at: float

class KeyManager:
    """
    The KeyManager is the central authority for cryptographic secrets within the Hub.
    It manages two distinct types of secrets:
    1. The Hub Root Secret: A long-term secret used by the Hub to prove its identity
       to spokes during mutual authentication. It maintains a rotation window to
       support system restores.
    2. ManagedKeys (Spoke Secrets): Short-to-medium term secrets used for HMAC
       signing of per-message traffic between the Hub and a specific spoke.

    Persistence is handled independently via encrypted JSON files in the data directory.
    """
    def __init__(self, system_path="keys.json", hub_secret_path="hub_secret.json",
                 recovery_root_path="hub_recovery_root.json"):
        """Set up storage paths and load (or create) all hub and spoke secrets."""
        # Resolve absolute paths to avoid PermissionErrors under systemd/different CWDs
        base_dir = os.path.dirname(os.path.abspath(__file__))
        data_dir = os.path.abspath(os.path.join(base_dir, "../../data"))
        os.makedirs(data_dir, exist_ok=True)
        # Defense in depth: this directory holds the Fernet-encrypted secret
        # stores (keys.json / hub_secret.json). The blobs are encrypted, but the
        # files' existence and metadata should not be world-readable/listable.
        # makedirs' mode is masked by the process umask, so chmod forces 0700
        # idempotently on both fresh and pre-existing data dirs. Best-effort —
        # a chmod failure (e.g. read-only FS) must NOT block startup.
        try:
            os.chmod(data_dir, 0o700)
        except OSError as e:  # noqa: BLE001
            logger.warning("Could not tighten %s to 0700: %s", data_dir, e)

        # File locations and the in-memory key tables.
        self.storage_path = os.path.join(data_dir, system_path)
        self.hub_secret_path = os.path.join(data_dir, hub_secret_path)
        self.keys: Dict[str, ManagedKey] = {} # { spoke_id: current_key }
        self.history: Dict[str, List[ManagedKey]] = {} # { spoke_id: [previous_keys] }
        self.recovery_root_path = os.path.join(data_dir, recovery_root_path)
        # Load or create the hub root secrets, the recovery root and the spoke keys.
        self.hub_secrets = self._load_or_generate_hub_secrets()
        self._recovery_root = self._load_or_generate_recovery_root()
        self.load_keys()

    @staticmethod
    def _plaintext_fallback_allowed() -> bool:
        """Whether a plaintext-JSON fallback is permitted when a secret store
        file fails Fernet decryption. Default ON (``1``) preserves the legacy
        migration path for files written before at-rest encryption; set
        ``LM_ALLOW_PLAINTEXT_FALLBACK=0`` to fail-closed so a botched rotation
        or lost key can NOT silently flip the highest-value secret stores to a
        plaintext read (the incident this guards against)."""
        # Share the HSM mode's mandatory fail-closed policy with every state store.
        from security.encryption import plaintext_fallback_allowed
        return plaintext_fallback_allowed()

    def _load_or_generate_hub_secrets(self) -> List[str]:
        """Loads or generates the persistent secrets used by the Hub.
        Maintains a window of the last 3 secrets.
        """
        # Load the existing secret file if there is one.
        if os.path.exists(self.hub_secret_path):
            try:
                with open(self.hub_secret_path, "rb") as f:
                    content = f.read()
                    try:
                        # Decrypt and parse; keep at most the newest three secrets.
                        decrypted = hub_encryption.decrypt(content)
                        data = json.loads(decrypted)
                        if isinstance(data, list):
                            return data[:3]
                        # Migration: if it was a single string
                        return [data] if isinstance(data, str) else [str(data)]
                    except Exception:
                        # Fallback to plain text for migration — only if the
                        # operator has not fail-closed it. A Fernet blob that
                        # won't decrypt (e.g. after a botched rotation that
                        # skipped this file) is NOT plaintext and must not be
                        # silently treated as such.
                        if not self._plaintext_fallback_allowed():
                            logger.error(
                                "hub_secret.json decryption failed and "
                                "LM_ALLOW_PLAINTEXT_FALLBACK=0 — refusing "
                                "plaintext fallback. Re-run rotate_fernet_key "
                                "or set LM_FERNET_KEY_PREVIOUS to the old key.")
                            raise
                        # Plaintext allowed: warn loudly so the operator knows.
                        logger.warning(
                            "hub_secret.json decrypted as PLAINTEXT (pre-"
                            "encryption migration). Set "
                            "LM_ALLOW_PLAINTEXT_FALLBACK=0 to fail-closed.")
                        # Read as plain text: a comma-separated list or a single secret.
                        text = content.decode().strip()
                        return [text] if "," not in text else text.split(",")
            # Any load failure falls through to generating a fresh secret.
            except Exception as e:
                logger.error(f"Failed to load hub secrets: {e}")
                from security.hsm import HSMError, enabled
                if enabled():
                    raise HSMError("Cannot load existing hub secrets in HSM mode") from None

        # Initial generation
        secrets_list = [secrets.token_urlsafe(64)]
        self._save_hub_secrets(secrets_list)
        return secrets_list

    def _load_or_generate_recovery_root(self) -> str:
        """Loads (or mints once) the Hub's recovery root — the seed for every
        spoke's durable recovery PSK.

        This secret is deliberately NEVER rotated, and that is the entire point.
        Every other hub→spoke authenticator rotates, and rotation is exactly
        what stranded the cs-svr-0* fleet: a spoke offline across more than
        ``len(hub_secrets)`` root rotations holds nothing that can verify the
        Hub, and with ``LM_HUB_TLS_VERIFY=0`` and no onboarding PSK it refuses
        the Hub forever (control_plane.py, "Hub identity unverified"). Recovery
        needed a physical reinstall. A non-rotating seed means the derived PSK a
        spoke persisted on its LAST good connect still verifies the Hub no
        matter how many rotations it missed.

        Confidentiality budget: this only ever proves Hub IDENTITY (it signs a
        Hub-generated challenge). It authorizes nothing and is never accepted as
        a spoke credential, so its compromise buys an attacker Hub impersonation
        against a spoke whose hub_secret is already stale — which already
        requires MITM position. Stored Fernet-encrypted at 0600 like the root
        secrets."""
        # Load the existing recovery root if there is one.
        if os.path.exists(self.recovery_root_path):
            try:
                with open(self.recovery_root_path, "rb") as f:
                    content = f.read()
                try:
                    # Decrypt and use the stored value if it is a non-empty string.
                    data = json.loads(hub_encryption.decrypt(content))
                    if isinstance(data, str) and data:
                        return data
                except Exception:
                    # Same fail-closed posture as the root-secret store: a blob
                    # that won't decrypt is NOT plaintext unless the operator
                    # has left the migration path open.
                    if not self._plaintext_fallback_allowed():
                        logger.error(
                            "hub_recovery_root.json decryption failed and "
                            "LM_ALLOW_PLAINTEXT_FALLBACK=0 — refusing plaintext "
                            "fallback.")
                        raise
                    # Read the file as plain text.
                    text = content.decode().strip()
                    # Use the plaintext value if the file was not empty.
                    if text:
                        logger.warning(
                            "hub_recovery_root.json decrypted as PLAINTEXT "
                            "(pre-encryption migration).")
                        return text
            except Exception as e:  # noqa: BLE001
                logger.error(f"Failed to load hub recovery root: {e}")
                from security.hsm import HSMError, enabled
                if enabled():
                    raise HSMError("Cannot load existing recovery root in HSM mode") from None

        # None loaded: mint a new recovery root, save it and use it.
        root = secrets.token_urlsafe(64)
        self._save_recovery_root(root)
        logger.info("Minted a new Hub recovery root (spoke recovery PSK seed).")
        return root

    def _save_recovery_root(self, root: str) -> None:
        """Encrypt and write the recovery root to disk with owner-only permissions."""
        try:
            # Encrypt the JSON-encoded root and write it out.
            encrypted = hub_encryption.encrypt(json.dumps(root, separators=(',', ':')))
            with open(self.recovery_root_path, "wb") as f:
                f.write(encrypted)
            # Restrict the file to the owner (best effort).
            try:
                os.chmod(self.recovery_root_path, 0o600)
            except OSError:
                pass
        # Log save failures rather than crashing.
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to save hub recovery root: {e}")

    def recovery_psk_for(self, spoke_id: str) -> str:
        """The durable per-spoke recovery PSK: ``HMAC(recovery_root, spoke_id)``.

        Derived rather than stored so the Hub can recompute it for any spoke at
        any time — including a spoke whose registry entry was hard-deleted and
        then re-added, which is precisely the "delete and re-add didn't help"
        case. Each spoke learns only its own value, and HMAC is one-way, so a
        rogue spoke cannot walk back to the root or sideways to a peer's PSK."""
        # HMAC the spoke id with the recovery root.
        return hmac.new(self._recovery_root.encode(), spoke_id.encode(),
                        hashlib.sha256).hexdigest()

    def sign_hub_challenge_recovery(self, challenge_bytes: bytes, spoke_id: str) -> str:
        """Signs ``challenge_bytes`` with ``spoke_id``'s recovery PSK.

        Rides alongside ``sign_hub_challenge``/``sign_hub_challenge_all`` as a
        third, rotation-independent proof of Hub identity. A spoke that has
        fallen outside the root-secret window verifies THIS instead and can then
        safely drop its stale hub_secrets and let the Hub re-provision."""
        # HMAC the challenge with this spoke's recovery PSK.
        return hmac.new(self.recovery_psk_for(spoke_id).encode(), challenge_bytes,
                        hashlib.sha256).hexdigest()

    def _save_hub_secrets(self, secrets_list: List[str]):
        """Encrypt and write the hub root secret list to disk with owner-only permissions."""
        try:
            # Serialise compactly, encrypt and write the file.
            json_data = json.dumps(secrets_list, separators=(',', ':'))
            encrypted_secret = hub_encryption.encrypt(json_data)
            with open(self.hub_secret_path, "wb") as f:
                f.write(encrypted_secret)
            try:
                os.chmod(self.hub_secret_path, 0o600)  # hub root secrets: not world-readable
            except OSError:
                pass
        # Log save failures rather than crashing.
        except Exception as e:
            logger.error(f"Failed to save hub secrets: {e}")

    def rotate_hub_secret(self) -> str:
        """
        Rotates the Hub's root identity secret.

        The Hub maintains a window of the last 3 root secrets. When a rotation occurs:
        1. A new 64-character URL-safe token is generated.
        2. The new secret is prepended to the `hub_secrets` list.
        3. The list is truncated to 3 entries.
        4. The updated list is encrypted and persisted to disk.

        This window allows spokes to verify the Hub's identity even if they have
        not yet received the latest rotation update or if they were restored
        from a backup.

        Returns:
            The new root secret as a string.
        """
        # Mint a new secret, put it first, keep three, and save.
        new_secret = secrets.token_urlsafe(64)
        self.hub_secrets.insert(0, new_secret)
        self.hub_secrets = self.hub_secrets[:3]
        self._save_hub_secrets(self.hub_secrets)
        return new_secret

    def sign_hub_challenge(self, challenge_bytes: bytes) -> str:
        """Signs a challenge using the most recent Hub secret."""
        # HMAC the challenge with the newest hub secret.
        return hmac.new(
            self.hub_secrets[0].encode(),
            challenge_bytes,
            hashlib.sha256
        ).hexdigest()

    def sign_hub_challenge_all(self, challenge_bytes: bytes) -> List[str]:
        """Signs a challenge with EVERY retained Hub secret (newest first).

        ``sign_hub_challenge`` only ever signs with ``hub_secrets[0]`` — the
        newest root secret. The 3-entry rotation window documented on
        ``rotate_hub_secret`` was meant to let a spoke that missed a rotation
        (or was restored from an older backup) still verify the Hub, but
        without this method that promise was never kept: a spoke holding
        ``hub_secrets[1]`` or ``[2]`` has no signature to check it against and
        falls through to the unverified-hub refusal path (fatal when
        LM_HUB_TLS_VERIFY=0 and no onboarding PSK is configured — the spoke
        retries forever). Returning a signature per retained secret lets the
        spoke try each of ITS stored hub_secrets against each of these,
        so any overlap between the two windows verifies. Callers must keep
        treating ``sign_hub_challenge``'s single-signature output as the
        canonical field for legacy spokes — this is an additive companion,
        not a replacement.
        """
        # One HMAC per retained hub secret, newest first.
        return [
            hmac.new(hs.encode(), challenge_bytes, hashlib.sha256).hexdigest()
            for hs in self.hub_secrets
        ]

    def _save_keys(self):
        """Encrypt and write all spoke keys (current and history) to disk."""
        # Build the JSON document of current keys and history.
        data = {
            "current": {sid: asdict(k) for sid, k in self.keys.items()},
            "history": {sid: [asdict(k) for k in ks] for sid, ks in self.history.items()}
        }
        # Serialise deterministically, encrypt and write the file.
        json_data = json.dumps(data, sort_keys=True, separators=(',', ':'))
        encrypted_data = hub_encryption.encrypt(json_data)
        with open(self.storage_path, "wb") as f:
            f.write(encrypted_data)
        # Restrict the file to the owner (best effort).
        try:
            os.chmod(self.storage_path, 0o600)  # spoke session keys: not world-readable
        except OSError:
            pass

    def load_keys(self):
        """Load spoke keys from disk, migrating a plaintext file to encrypted form."""
        # Nothing to load if the key file does not exist yet.
        if os.path.exists(self.storage_path):
            # Tracks whether we accepted a plaintext file that needs re-encrypting.
            migrated_from_plaintext = False
            # Read the raw file contents.
            try:
                with open(self.storage_path, "rb") as f:
                    content = f.read()
                    try:
                        # Try decrypting
                        decrypted = hub_encryption.decrypt(content)
                        data = json.loads(decrypted)
                    except Exception:
                        # Fallback to plain text for migration — only if the
                        # operator has not fail-closed it. A Fernet blob that
                        # won't decrypt (e.g. after a botched rotation that
                        # skipped this file) is NOT plaintext JSON; reading it
                        # as text would raise and be swallowed by the outer
                        # except, leaving the hub keyless — preferable to
                        # silently exposing every session key via a plaintext
                        # read of a mis-decrypted blob.
                        if not self._plaintext_fallback_allowed():
                            logger.error(
                                "keys.json decryption failed and "
                                "LM_ALLOW_PLAINTEXT_FALLBACK=0 — refusing "
                                "plaintext fallback. Re-run rotate_fernet_key "
                                "or set LM_FERNET_KEY_PREVIOUS to the old key.")
                            raise
                        # Plaintext allowed: warn and plan to re-encrypt on the next save.
                        logger.warning(
                            "keys.json decrypted as PLAINTEXT (pre-encryption "
                            "migration); will re-encrypt on next save. Set "
                            "LM_ALLOW_PLAINTEXT_FALLBACK=0 to fail-closed.")
                        # Re-read the file as plain JSON and remember to re-encrypt it.
                        with open(self.storage_path, "r") as pf:
                            data = json.load(pf)
                        migrated_from_plaintext = True

                    # Rebuild ManagedKey objects for current keys and history.
                    for sid, k in data["current"].items():
                        self.keys[sid] = ManagedKey(**k)
                    for sid, ks in data["history"].items():
                        self.history[sid] = [ManagedKey(**k) for k in ks]
            # On any load error, log it and keep the tables empty.
            except Exception as e:
                logger.error(f"Error loading keys from {self.storage_path}: {e}")
                from security.hsm import HSMError, enabled
                if enabled():
                    raise HSMError("Cannot load existing spoke keys in HSM mode") from None
                return
            # One-time migration: a plaintext keys.json was just accepted. Re-save
            # under the primary Fernet key immediately so the file stops sitting
            # on disk in cleartext (the next _save_keys writes ciphertext). This
            # runs even when current/history are empty (a fresh hub with no spokes
            # yet) — the file shape was already validated above (json.load + the
            # "current"/"history" accessors), so re-saving an empty-but-valid
            # plaintext file as ciphertext is safe and closes the gap where a
            # never-populated keys.json stayed plaintext forever.
            if migrated_from_plaintext:
                # Re-save under encryption; a failure is only a warning.
                try:
                    self._save_keys()
                    logger.info("Migrated keys.json to Fernet at-rest encryption.")
                except Exception as e:
                    logger.warning(f"keys.json plaintext→Fernet re-save failed: {e}")

    def generate_first_secret(self, spoke_id: str) -> str:
        """
        Generates a 'First Secret' for a new spoke to use for onboarding.

        If the spoke already holds a key (re-approve, or zero-touch re-onboard of
        an already-keyed spoke), save the existing key to history first —
        mirroring ``rotate_key`` — so a missed ``SPOKE_UPDATE_SESSION_KEY`` push
        can't permanently lock out a spoke that was already keyed. Without this,
        overwriting ``keys[spoke_id]`` destroys the only key the spoke still
        holds with no fallback, and one dropped delivery = permanent skew.
        """
        # Move any existing key into history before replacing it.
        existing = self.keys.get(spoke_id)
        if existing is not None:
            # Make sure the spoke has a history list to insert into.
            if spoke_id not in self.history:
                self.history[spoke_id] = []
            self.history[spoke_id].insert(0, existing)
            # Keep 3 previous keys (Total: Current + 3 Previous) — mirrors the
            # hub root secret's 3-entry rotation window (see
            # KeyManager.rotate_hub_secret). A spoke that was connected during
            # a rotation but dropped before adopting the pushed
            # SPOKE_UPDATE_SESSION_KEY, then missed a SECOND rotation while
            # offline, previously had no path back: only 1 previous key was
            # kept, so its stale-but-real secret fell out of the window and
            # get_valid_key/verify_signature both rejected it, forcing a full
            # re-onboard. 3 deep tolerates that double-miss.
            self.history[spoke_id] = self.history[spoke_id][:3]

        # Mint a short-lived first secret, store it and save.
        secret = secrets.token_urlsafe(32)
        key = ManagedKey(
            key_id=str(uuid.uuid4()),
            secret=secret,
            created_at=time.time(),
            expires_at=time.time() + 3600 # First secret expires in 1 hour
        )
        # Make it the spoke's current key and persist.
        self.keys[spoke_id] = key
        self._save_keys()
        return secret

    def rotate_key(self, spoke_id: str) -> ManagedKey:
        """
        Rotates the session key for a specific spoke.
        """
        # Move the current key into history.
        if spoke_id in self.keys:
            old_key = self.keys[spoke_id]
            if spoke_id not in self.history:
                self.history[spoke_id] = []
            self.history[spoke_id].insert(0, old_key)
            # Keep 3 previous keys (Total: Current + 3 Previous) — see the
            # matching comment in generate_first_secret for the rationale
            # (mirrors the hub root secret's 3-deep rotation window).
            self.history[spoke_id] = self.history[spoke_id][:3]

        # Mint a new 30-day key, store it and save.
        new_key = ManagedKey(
            key_id=str(uuid.uuid4()),
            secret=secrets.token_urlsafe(32),
            created_at=time.time(),
            expires_at=time.time() + (30 * 24 * 3600) # 30 days
        )
        self.keys[spoke_id] = new_key
        self._save_keys()
        return new_key

    def delete_spoke_key(self, spoke_id: str):
        """
        Completely removes all keys and history for a spoke.
        This forces the spoke to undergo a new 'first-secret' onboarding.
        """
        # Drop the spoke's current key and history, then save.
        self.keys.pop(spoke_id, None)
        self.history.pop(spoke_id, None)
        self._save_keys()
        logger.info(f"Completely wiped keys for spoke {spoke_id}")

    def rename_spoke_keys(self, old_id: str, new_id: str) -> None:
        """Re-key a spoke's current key + history from ``old_id`` → ``new_id``.

        Called when a cloned+renamed spoke reconnects with the same install UUID
        but a new spoke_id: the renamed spoke still holds the SAME ``SPOKE_SECRET``
        (cloned from .env), so re-keying its key material to the new id lets
        :meth:`get_valid_key` authenticate it seamlessly — without this the new id
        has no key and falls into pending-negotiation, making approval carryover
        useless. Idempotent. Caller persists via the internal ``_save_keys``.
        """
        # Nothing to do if the id did not change.
        if old_id == new_id:
            return
        # Move current key and history to the new id, tracking whether anything moved.
        moved = False
        # Move the current key, if any.
        if old_id in self.keys:
            self.keys[new_id] = self.keys.pop(old_id)
            moved = True
        # Move the key history, if any.
        if old_id in self.history:
            self.history[new_id] = self.history.pop(old_id)
            moved = True
        # Save and log only if something was moved.
        if moved:
            self._save_keys()
            logger.info(f"Re-keyed spoke keys {old_id} → {new_id}")

    def get_valid_key(self, spoke_id: str, secret: str) -> Optional[str]:
        """
        Validates a secret against the current key or the history of keys.
        Returns the key_id if valid.
        """
        # Check current
        current = self.keys.get(spoke_id)
        if current and hmac.compare_digest(current.secret, secret):
            return current.key_id

        # Check history
        for key in self.history.get(spoke_id, []):
            if hmac.compare_digest(key.secret, secret):
                return key.key_id

        return None

    def get_keys_due_for_rotation(self, days: int = 30) -> List[str]:
        """Spoke IDs due for rotation: keys created more than ``days`` ago, OR
        whose ``expires_at`` has passed.

        The second clause makes the zero-touch bootstrap's short lifetime real:
        ``generate_first_secret`` stamps ``expires_at = now + 3600`` (1 hour) so
        a captured bootstrap secret is only good briefly before the hub
        proactively rotates it into a full 30-day key. Previously this field was
        set but never read — rotation was driven solely by ``created_at`` (30
        days), so the "first secret expires in 1 hour" comment was a lie and the
        bootstrap secret actually lived 30 days. Now the hourly rotation loop
        picks up an expired first secret the first tick after it expires (worst
        case ~2h: 1h expiry + up to 1h to the next loop tick). A rotated key's
        ``expires_at`` is ``created_at + 30d``, so the two clauses agree for
        full keys — no double-rotation.
        """
        # Age threshold in seconds and the list of due spokes.
        now = time.time()
        threshold = days * 24 * 3600
        due = []
        # Due if too old, or if its own expiry time has passed.
        for sid, key in self.keys.items():
            if (now - key.created_at) > threshold:
                due.append(sid)
            elif key.expires_at and now > key.expires_at:
                due.append(sid)
        # Spokes whose keys need rotating.
        return due

    def sign_message(self, spoke_id: str, message_dict: Dict[str, Any]) -> str:
        """
        Signs a message dictionary using the current secret for the spoke.
        Uses canonical serialization for deterministic results.
        """
        # The spoke must have a key to sign with.
        key = self.keys.get(spoke_id)
        if not key:
            raise ValueError(f"No key found for spoke {spoke_id}")

        # Sign with the spoke's current secret.
        return MessageSigner(key.secret).sign(message_dict)

    def current_session_secret(self, spoke_id: str) -> Optional[str]:
        """The session secret currently held for a spoke, or None if it has none.

        Callers delivering a NEW session key capture this BEFORE
        ``generate_first_secret``/``rotate_key`` so they can sign the
        ``SPOKE_UPDATE_SESSION_KEY`` push with the secret the spoke still holds
        (it cannot verify a frame signed with the new secret it has not yet
        installed). None means the spoke is pending (no secret) — it accepts
        the delivery unauthenticated.
        """
        # Return the current secret, or None if the spoke has no key.
        key = self.keys.get(spoke_id)
        return key.secret if key else None

    def encode_frame(self, spoke_id: str, message_dict: Dict[str, Any]) -> str:
        """Serialize + sign ``message_dict`` into the wire form ``<sig>.<body>``
        using the spoke's current key. The receiver verifies the RECEIVED body
        bytes directly (no re-serialization), so this replaces the sign()+dumps()
        that dominated per-frame CPU."""
        # The spoke must have a key to encode with.
        key = self.keys.get(spoke_id)
        if not key:
            raise ValueError(f"No key found for spoke {spoke_id}")
        # Sign and serialise with the current secret.
        return MessageSigner(key.secret).encode_frame(message_dict)

    def encode_frame_with_secret(self, secret: str, message_dict: Dict[str, Any]) -> str:
        """``encode_frame`` with an EXPLICIT secret (SPOKE_UPDATE_SESSION_KEY
        delivery — signed with the PREVIOUS secret the spoke still holds)."""
        # Sign and serialise with the given secret.
        return MessageSigner(secret).encode_frame(message_dict)

    def verify_signature_source(self, spoke_id: str, message_bytes: bytes,
                                signature: str) -> Optional[str]:
        """Which key verified the signature: ``"current"``, ``"history"``, or ``None``.

        Accepts the current key OR any key in the rotation history, mirroring
        ``get_valid_key``'s auth-time acceptance. Without the history window a
        frame signed with the just-rotated-out key (in flight when
        ``rotate_key`` pushed the new secret to the spoke) would wrongly fail,
        creating an auth/verify asymmetry where a spoke authenticates via the
        history window but every subsequent frame fails verification.

        Distinguishing current-vs-history lets the hub detect a spoke that
        authenticated via the rotation window but never adopted the current key
        (it missed the ``SPOKE_UPDATE_SESSION_KEY`` push) — the caller can then
        re-deliver the current key signed with the previous secret so the spoke
        can adopt it without a full re-onboard (see
        ``main.py::_maybe_redeliver_session_key``).
        """
        # Try the current key first.
        key = self.keys.get(spoke_id)
        # Signature matches the current key.
        if key and MessageSigner(key.secret).verify_bytes(message_bytes, signature):
            return "current"
        # Rotation window: tolerate frames signed with the previous key.
        for hist in self.history.get(spoke_id, []):
            if MessageSigner(hist.secret).verify_bytes(message_bytes, signature):
                return "history"
        return None

    def verify_signature(self, spoke_id: str, message_bytes: bytes, signature: str) -> bool:
        """Verifies the HMAC signature of a message (current key OR history)."""
        # Valid if any key (current or history) verified it.
        return self.verify_signature_source(spoke_id, message_bytes, signature) is not None

    def previous_session_secret(self, spoke_id: str) -> Optional[str]:
        """The most-recent prior secret the spoke may still hold, or None.

        Used to sign a re-delivered ``SPOKE_UPDATE_SESSION_KEY`` so a spoke that
        missed the rotation push can verify the redelivery with the key it still
        has (its ``self.signer`` == this previous secret when auth passed via the
        history window). ``get_valid_key``/``verify_signature`` now tolerate up
        to 3 kept entries (see ``rotate_key``), but this always returns only the
        MOST RECENT one — a spoke that authenticated via an OLDER entry than
        that (2 or 3 rotations back) needs a full ``SPOKE_UPDATE_SESSION_KEY``
        redelivery signed some other way, not this shortcut.
        """
        # Newest history entry, if any.
        hist = self.history.get(spoke_id, [])
        return hist[0].secret if hist else None
