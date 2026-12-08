"""Transparent at-rest encryption for Hub JSON state files.

Owns the ``HubEncryption`` singleton (``hub_encryption``) that wraps
``cryptography.fernet.Fernet`` to encrypt/decrypt persisted JSON such as
``hub_secret.json``, ``keys.json``, ``system.json``, and ``tenants.json``.
The primary key is sourced either from Azure Key Vault (Tier 1 — opt-in via
``LM_FERNET_KEY_KV_SECRET``, off-disk) or the ``LM_FERNET_KEY`` env var (the
default, and the fallback when a configured vault is momentarily
unreachable); one of the two is REQUIRED, fail-closed. See
``_resolve_primary_key`` for the exact resolution order. A weak
machine-id-derived key is retained only as ``_legacy_fernet`` so blobs
encrypted before ``LM_FERNET_KEY`` was deployed remain decryptable
(transparent migration — new writes always use the primary key).

This module is consumed by ``security/key_manager.py`` (which encrypts/decrypts
the key and hub-secret stores) and by ``state/manager.py`` (which uses
``hub_encryption`` to protect broader persisted state). It is not involved in
per-message wire signing — that is ``security/signer.py``.
"""

# os: env-var configuration and file existence checks.
import os
# base64 encodes the derived legacy key into Fernet's key format.
import base64
# sys.platform limits the /proc scrub to Linux.
import sys
# Fernet is the symmetric authenticated encryption used for all state files.
from cryptography.fernet import Fernet
# SHA-256 and PBKDF2 derive the legacy machine-id key.
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
# Standard-library logging for key loading and hardening messages.
import logging

try:
    from . import hsm as _hsm
except ImportError:  # standalone rotate_fernet_key.py imports encryption directly
    import hsm as _hsm

# One named logger so encryption messages can be filtered together.
logger = logging.getLogger("Encryption")


def plaintext_fallback_allowed() -> bool:
    """Whether a plaintext-JSON fallback is permitted when an at-rest state
    file fails Fernet decryption. Default ON (``1``) preserves the legacy
    migration path for files written before at-rest encryption; set
    ``LM_ALLOW_PLAINTEXT_FALLBACK=0`` to fail-closed so a botched rotation or
    lost key can NOT silently flip a state file (system.json/tenants.json/
    sessions/simulations) to a plaintext read. Shared by KeyManager (secrets)
    and the StateManager/SimulationsStore plaintext fallbacks so the operator's
    fail-closed promise holds across EVERY encrypted store, not just keys."""
    # HSM custody must never degrade to plaintext, regardless of migration defaults.
    if _hsm.enabled():
        return False
    # Default "1" keeps the fallback; any other value fails closed.
    return os.environ.get("LM_ALLOW_PLAINTEXT_FALLBACK", "1").strip() in ("1", "true", "yes")


class HubEncryption:
    """
    Handles transparent at-rest encryption for Hub JSON files
    (hub_secret.json, keys.json, system.json, tenants.json).

    Key source: a full base64 Fernet key, from either Azure Key Vault (Tier 1 —
    opt-in via LM_FERNET_KEY_KV_SECRET naming the secret, off-disk) or the
    LM_FERNET_KEY env var (the default, and the fallback when a configured
    vault is momentarily unreachable). One of the two is REQUIRED, fail-closed.
    Generate a key with:
      python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    If neither source yields a valid key, initialization raises and the Hub will not start.

    A weak machine-id-derived key is still computed as `_legacy_fernet` ONLY so that blobs
    encrypted before LM_FERNET_KEY was deployed remain decryptable (transparent migration):
    decrypt tries the primary key first, then the legacy key. New writes always use the
    primary (LM_FERNET_KEY) key, so state migrates off the legacy key as it is rewritten.
    """
    def __init__(self):
        # Raw primary key string, captured at load so consumers that legitimately
        # need the key material (e.g. oidc.py's state-cookie HMAC fallback) can
        # read it from HERE instead of re-reading os.environ — which lets us DROP
        # LM_FERNET_KEY from the environment after load (Tier-0 root/LPE
        # hardening: shrink the /proc/<pid>/environ window a root reader can grab
        # the key from without ptrace/core-dump).
        self._primary_key_str: str = ""
        self.hsm_keyring = None
        self._previous_key_strs = []
        if _hsm.enabled():
            if any(os.environ.get(name, "").strip() for name in (
                    "LM_FERNET_KEY", "LM_FERNET_KEY_PREVIOUS", "LM_FERNET_KEY_KV_SECRET")):
                raise _hsm.HSMError("HSM mode forbids raw-key and secret-value boot sources")
            # Resolve all versions before constructing any consumer or touching state.
            self.hsm_keyring, keys = _hsm.load_keyring(
                os.environ["LM_HSM_KEYRING"], os.environ.get("LM_HSM_CONTEXT", ""),
                os.environ.get("LM_HSM_KEYRING_SHA256", ""))
            self._primary_key_str = keys[0]
            self._previous_key_strs = keys[1:]
            self.fernet = Fernet(keys[0].encode())
            self._previous_fernets = [Fernet(key.encode()) for key in keys[1:]]
            self._legacy_fernet = None
            self._decrypt_chain = [self.fernet] + self._previous_fernets
            logger.info("Loaded HSM-wrapped hub data keys; raw-key and legacy fallbacks are disabled.")
            return
        # Build the legacy key, load the required primary key, then any previous rotation keys.
        self._legacy_fernet = self._derive_machine_id_fernet()
        self.fernet = self._load_primary_fernet()
        self._previous_fernets = self._load_previous_fernets()
        # Optionally remove the key from the environment now that it is held in memory.
        self._maybe_drop_env_key()
        # Decrypt attempt order: current primary key, then any PREVIOUS
        # (post-rotation) keys, then the legacy machine-id key. A blob that only
        # decrypts via a non-primary key is re-encrypted under the primary the
        # next time it's written (state manager re-key on load) so the fleet
        # migrates off old keys instead of stranding files — the exact failure
        # that left system.json/tenants.json unreadable after a rotation.
        self._decrypt_chain = [self.fernet] + self._previous_fernets + [self._legacy_fernet]

    def _load_previous_fernets(self) -> list:
        """Old Fernet keys kept ONLY for decrypt fallback after a key rotation,
        from ``LM_FERNET_KEY_PREVIOUS`` (comma- or space-separated list of full
        base64 Fernet keys). Set it to the OLD key(s) when you rotate
        ``LM_FERNET_KEY`` so the hub can still read state encrypted under them;
        those blobs migrate to the current key on their next save. Invalid
        entries are skipped with a warning (never fatal)."""
        # Accept commas or spaces between keys; each valid one becomes a Fernet object.
        raw = os.getenv("LM_FERNET_KEY_PREVIOUS", "") or ""
        out = []
        for tok in raw.replace(",", " ").split():
            try:
                out.append(Fernet(tok.strip().encode()))
                self._previous_key_strs.append(tok.strip())
            except Exception as e:  # noqa: BLE001
                logger.warning("Ignoring invalid key in LM_FERNET_KEY_PREVIOUS: %s", e)
        # Mention how many fallback keys are active.
        if out:
            logger.info("Loaded %d previous Fernet key(s) for decrypt fallback.", len(out))
        return out

    def _derive_machine_id_fernet(self) -> Fernet:
        """Legacy key derivation from the machine-id (INSECURE; fallback only)."""
        # Read the machine id, then stretch it with PBKDF2-SHA256 (100k rounds) into 32 bytes.
        machine_id = self._get_machine_id()
        salt = b'lab-manager-salt-2026'  # legacy; only used by the fallback path
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        # Derive the key and encode it as a Fernet key.
        key = kdf.derive(machine_id.encode())
        return Fernet(base64.urlsafe_b64encode(key))

    def _load_primary_fernet(self) -> Fernet:
        """Load + validate the primary Fernet key, stash the raw value, return a
        ``Fernet``.

        Key source, in order:
          1. **Tier 1 — Azure Key Vault** (only when ``LM_FERNET_KEY_KV_SECRET``
             names a secret AND a vault is reachable): fetch the key from Key
             Vault so it never lives on disk in ``.env``. See
             ``_resolve_primary_key`` — this is a no-op on-prem (the env var is
             unset), so a non-Azure install keeps the pure env behavior.
          2. **Env** — ``LM_FERNET_KEY`` (the on-prem / default path, and the
             migration fallback when a configured vault is momentarily
             unreachable).

        REQUIRED (fail-closed): if neither source yields a valid key this raises
        and the hub will not start. The weak machine-id key is kept only as
        ``_legacy_fernet`` for transparent decrypt of pre-``LM_FERNET_KEY``
        blobs (new writes use the primary key)."""
        # Find the key (Key Vault or env); refuse to start without one.
        key_str, source = self._resolve_primary_key()
        if not key_str:
            raise RuntimeError(
                "No Fernet key available. At-rest encryption requires a key. "
                "Set LM_FERNET_KEY (see .env.example), or — for the off-disk "
                "'Tier 1' path — set LM_FERNET_KEY_KV_SECRET (the Key Vault "
                "secret name) plus LM_KEYVAULT_URL and install the Azure SDK. "
                "Generate a key with: python -c \"from cryptography.fernet import "
                "Fernet; print(Fernet.generate_key().decode())\"."
            )
        # Validate the key format; a malformed key also stops startup with a clear message.
        try:
            fernet = Fernet(key_str.encode())
        except Exception as e:
            raise RuntimeError(
                f"The Fernet key from {source} is not a valid Fernet key: {e}")
        # Stash the validated raw key so consumers (oidc.py, key_vault.py) can get
        # it from the singleton after we drop LM_FERNET_KEY from os.environ.
        self._primary_key_str = key_str
        # Note in the log when the key came from Key Vault.
        if source.startswith("keyvault"):
            logger.info("Loaded primary Fernet key from %s (off-disk Tier 1).", source)
        return fernet

    def _resolve_primary_key(self) -> tuple:
        """Resolve the raw primary Fernet key string + a source label.

        Tier 1 (Key Vault) is attempted ONLY when ``LM_FERNET_KEY_KV_SECRET`` is
        set — that env var is the explicit opt-in that says "the master key lives
        in the vault under this name". When set, the key is fetched via the shared
        ``security.credential_store`` provider (which reads ``LM_KEYVAULT_URL`` /
        ``LM_KEYVAULT_CLIENT_ID`` and uses managed identity). A configured-but-
        unreachable vault does NOT hard-fail: it falls back to ``LM_FERNET_KEY``
        (env) with a warning, so a migrating deployment that still keeps the key
        in ``.env`` stays bootable. Returns ``("", "")`` if nothing resolves."""
        # Key Vault is only tried when an operator names the secret to fetch.
        kv_secret = (os.getenv("LM_FERNET_KEY_KV_SECRET") or "").strip()
        if kv_secret:
            # Use the vault value if it came back; otherwise warn and fall through to the env var.
            val = self._fetch_key_from_vault(kv_secret)
            if val:
                return val.strip(), f"keyvault:{kv_secret}"
            logger.warning(
                "LM_FERNET_KEY_KV_SECRET=%r is set but the key could not be "
                "fetched from Key Vault (SDK missing, LM_KEYVAULT_URL unset, "
                "auth/network error, or secret absent). Falling back to "
                "LM_FERNET_KEY from the environment if present.", kv_secret)
        # The plain environment variable is the default key source.
        env_key = (os.getenv("LM_FERNET_KEY") or "").strip()
        if env_key:
            return env_key, "env"
        # Neither source produced a key.
        return "", ""

    @staticmethod
    def _fetch_key_from_vault(secret_name: str):
        """Best-effort fetch of ``secret_name`` from Azure Key Vault via the
        shared credential provider. Returns the secret value or ``None`` (never
        raises — a vault problem must not crash import)."""
        # Import the credential store from either the package or the flat module path.
        try:
            from security.credential_store import get_credential_provider
        except ImportError:  # pragma: no cover - import-path fallback
            # Use the provider only if it is Key Vault and ready; any error means "no key".
            try:
                from credential_store import get_credential_provider
            except Exception:  # noqa: BLE001
                return None
        # Read /proc/self/stat and pick out the environment start/end addresses.
        try:
            provider = get_credential_provider()
            if getattr(provider, "name", "") != "keyvault" or not provider.ready:
                return None
            return provider.get_secret(secret_name)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Key Vault fetch of Fernet key %r failed: %s",
                           secret_name, exc)
            return None

    @staticmethod
    def _proc_env_bounds() -> tuple:
        """``(env_start, env_end)`` of this process's ORIGINAL environment block
        as the kernel records it in ``mm_struct`` — the exact region
        ``/proc/<pid>/environ`` serves. Parsed from ``/proc/self/stat``, whose
        fields 50/51 (1-based, see proc(5)) hold those addresses. ``comm``
        (field 2) can contain spaces and parentheses, so the split starts after
        the LAST ``)``; the remainder begins at field 3, hence the ``- 3``
        offsets. Returns ``(0, 0)`` if anything is off."""
        try:
            with open("/proc/self/stat", "r", encoding="utf-8",
                      errors="replace") as fh:
                stat = fh.read()
            tail = stat[stat.rindex(")") + 2:].split()
            return int(tail[50 - 3]), int(tail[51 - 3])
        except Exception:  # noqa: BLE001 — never fatal, hardening is best-effort
            return 0, 0

    def _scrub_proc_environ(self, names) -> list:
        """Zero out ``NAME=value`` entries in the process's original stack
        environment block so they vanish from ``/proc/<pid>/environ``.

        ``os.environ.pop()`` is NOT sufficient: it calls ``unsetenv``, which
        edits the C ``environ`` pointer array, while ``/proc/<pid>/environ`` is
        served straight from the immutable ``env_start..env_end`` stack range
        recorded at ``execve`` time. So a popped secret stayed fully readable by
        root — the precise exposure this control exists to close. Writing zeros
        over the entry through ``/proc/self/mem`` (a process may always write
        its own memory) actually removes it.

        Only the matched entries are overwritten, so every other variable stays
        visible to operators. Linux-only and entirely best-effort: any failure
        is logged at debug and ignored, since failing to harden must never stop
        the hub from booting. Returns the names actually scrubbed."""
        # Nothing to do without names, or on non-Linux systems (no /proc).
        if not names or not sys.platform.startswith("linux"):
            return []
        # Locate the environment block; give up if the bounds are unusable.
        env_start, env_end = self._proc_env_bounds()
        if env_end <= env_start:
            return []
        # Names we actually wiped.
        scrubbed = []
        # Open our own memory, read the whole environment block, and search it for each name.
        try:
            with open("/proc/self/mem", "r+b", buffering=0) as mem:
                mem.seek(env_start)
                block = mem.read(env_end - env_start)
                for name in names:
                    needle = (name + "=").encode()
                    pos = 0
                    # Scan for every occurrence of "NAME=" in the block.
                    while True:
                        idx = block.find(needle, pos)
                        if idx == -1:
                            break
                        # Entries are NUL-separated; a match must start one.
                        # Guards against LM_FERNET_KEY matching inside
                        # X_LM_FERNET_KEY=... or a value that quotes the name.
                        if idx != 0 and block[idx - 1] != 0:
                            pos = idx + 1
                            continue
                        # The entry ends at the next NUL byte (or the end of the block).
                        end = block.find(b"\0", idx)
                        if end == -1:
                            end = len(block)
                        # Overwrite the entry with zero bytes and continue searching after it.
                        mem.seek(env_start + idx)
                        mem.write(b"\0" * (end - idx))
                        if name not in scrubbed:
                            scrubbed.append(name)
                        pos = end
        # Any failure (permissions, non-Linux /proc) is logged quietly and ignored.
        except Exception as exc:  # noqa: BLE001 — best-effort hardening
            logger.debug("/proc/self/mem environ scrub skipped: %s", exc)
        return scrubbed

    def _maybe_drop_env_key(self) -> None:
        """Remove ``LM_FERNET_KEY``/``LM_FERNET_KEY_PREVIOUS`` from ``os.environ``
        AND from ``/proc/<pid>/environ`` once they are loaded (Tier-0 root/LPE
        hardening).

        The key material stays in-process (Fernet objects + ``_primary_key_str``);
        this only removes it from the environment, which a root reader can slurp
        WITHOUT ptrace or a core dump. systemd re-sources the key from ``.env``
        (``EnvironmentFile``) on every restart, so this does not affect the hub's
        own restart path.

        Two steps are required, and the second used to be missing: ``os.environ``
        for anything that re-reads the var in-process, and a ``/proc/self/mem``
        scrub of the original stack block for ``/proc/<pid>/environ``, which
        ``unsetenv`` does not touch. See ``_scrub_proc_environ``.

        OPT-IN (default OFF): enabled by ``LM_DROP_FERNET_KEY_ENV=1`` — set by the
        installer in the hub's systemd unit. Kept opt-in so the test suite and any
        tooling that constructs the singleton in a shell keep the env var by
        default. ``LM_KEEP_FERNET_KEY_ENV=1`` force-disables it even when the drop
        flag is on (the rotate CLI sets this). No-op if the key material could not
        be captured (fail-safe)."""
        # Only act when the drop is enabled, not force-disabled, and the key was captured.
        if os.environ.get("LM_DROP_FERNET_KEY_ENV", "").strip() not in ("1", "true", "yes"):
            return
        if os.environ.get("LM_KEEP_FERNET_KEY_ENV", "").strip() in ("1", "true", "yes"):
            return
        if not self._primary_key_str:
            return
        # Remove both key variables from os.environ, remembering which were present.
        names = ("LM_FERNET_KEY", "LM_FERNET_KEY_PREVIOUS")
        dropped = []
        for var in names:
            if os.environ.pop(var, None) is not None:
                dropped.append(var)
        # Always attempt the /proc scrub, even when os.environ no longer carries
        # the var: the stack block keeps whatever execve() was handed, so a var
        # already popped by other code is still sitting there in the clear.
        scrubbed = self._scrub_proc_environ(names)
        # Log what was removed (names only, never values).
        if dropped or scrubbed:
            logger.info(
                "Dropped %s from the process environment after load "
                "(root/LPE hardening: /proc/<pid>/environ no longer exposes the "
                "at-rest key; scrubbed there: %s). Unset LM_DROP_FERNET_KEY_ENV "
                "to disable.",
                ", ".join(dropped) or "nothing",
                ", ".join(scrubbed) or "nothing",
            )

    def primary_key(self) -> str:
        """The raw primary Fernet key string captured at load. Prefer this over
        ``os.environ['LM_FERNET_KEY']`` — the env var is dropped after load."""
        # Hand out the in-memory copy captured at load.
        return self._primary_key_str

    def _get_machine_id(self) -> str:
        """Retrieves the unique machine ID from the system."""
        # Standard Linux locations of the machine id; return the first readable one.
        paths = ['/etc/machine-id', '/var/lib/dbus/machine-id']
        for path in paths:
            if os.path.exists(path):
                try:
                    with open(path, 'r') as f:
                        return f.read().strip()
                except Exception as e:
                    logger.error(f"Failed to read {path}: {e}")

        # Mac/BSD fallback: Use the hardware UUID or MAC address
        import uuid
        machine_uuid = str(uuid.getnode())

        # Still try the fallback path for persistent override
        fallback_path = "/etc/lm-encryption-secret"
        if os.path.exists(fallback_path):
            try:
                with open(fallback_path, 'r') as f:
                    return f.read().strip()
            except Exception as e:
                logger.error(f"Failed to read fallback secret: {e}")

        # If we have a stable hardware ID, use it as the base for the fallback secret
        return machine_uuid

    def encrypt(self, data: str) -> bytes:
        """Encrypts a string and returns the ciphertext bytes."""
        # Always encrypt with the primary key.
        return self.fernet.encrypt(data.encode())

    def decrypt(self, ciphertext: bytes) -> str:
        """Decrypts ciphertext, trying the current key, then PREVIOUS (rotation)
        keys, then the legacy machine-id key (transparent migration)."""
        # Return only the plaintext, discarding the "used primary key" flag.
        return self.decrypt_with_meta(ciphertext)[0]

    def decrypt_with_meta(self, ciphertext: bytes):
        """Like ``decrypt`` but returns ``(plaintext, used_primary)``.

        Tries every key in ``_decrypt_chain`` in order (current → previous →
        legacy). ``used_primary`` is False when a fallback key succeeded, which
        signals the caller (state manager) to re-encrypt the blob under the
        current key so it stops depending on the old key. Raises the primary
        key's error if NONE succeed (preserving the original failure surface)."""
        # Try each key in order; remember the first error to re-raise if all fail.
        first_err = None
        for f in self._decrypt_chain:
            try:
                return f.decrypt(ciphertext).decode(), (f is self.fernet)
            except Exception as e:  # noqa: BLE001
                if first_err is None:
                    first_err = e
        # No key could decrypt the blob.
        raise first_err

    def encrypt_bytes(self, data: bytes) -> bytes:
        """Encrypt raw bytes (no str round-trip). Used by the hub data cache,
        which encrypts already-compressed bytes so the str-based ``encrypt``
        would force a pointless base64/decode step."""
        # Always encrypt with the primary key.
        return self.fernet.encrypt(data)

    def decrypt_bytes(self, ciphertext: bytes) -> bytes:
        """Bytes counterpart of ``decrypt``: same key chain (current →
        previous → legacy), so a cache file written before a key rotation still
        loads. Raises the primary key's error when no key works."""
        # Try each key in order; remember the first error to re-raise if all fail.
        first_err = None
        for f in self._decrypt_chain:
            try:
                return f.decrypt(ciphertext)
            except Exception as e:  # noqa: BLE001
                if first_err is None:
                    first_err = e
        # No key could decrypt the data.
        raise first_err

# Singleton instance for the process
hub_encryption = HubEncryption()


def primary_fernet_key() -> str:
    """Best-effort accessor for the raw primary Fernet key string.

    Reads it from the loaded ``hub_encryption`` singleton (which captured it
    before dropping ``LM_FERNET_KEY`` from ``os.environ``), falling back to the
    env var if the singleton is somehow unavailable or the key was kept in env
    (``LM_KEEP_FERNET_KEY_ENV=1``). Returns ``""`` if nothing is resolvable.

    Consumers that historically read ``os.environ['LM_FERNET_KEY']`` (e.g.
    ``oidc.py``'s state-cookie HMAC fallback) MUST use this so they keep working
    after the env-drop."""
    # Prefer the in-memory key from the singleton.
    try:
        k = hub_encryption.primary_key()
        if k:
            return k
    except Exception:  # noqa: BLE001
        pass
    # Fall back to the env var (or "" if not set).
    return (os.environ.get("LM_FERNET_KEY", "") or "").strip()
