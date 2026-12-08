"""Offline HSM custody, migration, recovery and authorization regressions."""
import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import zlib

import pytest
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

import key_vault
import routes.hsm as hsm_routes
import security.encryption as encryption
from security import hsm, hsm_setup
from security.rotate_fernet_key import rotate

KEY_ID = "https://example.vault.azure.net/keys/custody/" + "1" * 32
NEXT_ID = "https://example.vault.azure.net/keys/custody/" + "2" * 32
CONTEXT = "a" * 32
HEADERS = {"Origin": "https://testserver"}


@pytest.fixture(scope="module")
def rsa_keys():
    """Provide disposable RSA keys; no cloud, metadata or real credentials."""
    return {key: rsa.generate_private_key(public_exponent=65537, key_size=3072)
            for key in (KEY_ID, NEXT_ID)}


@pytest.fixture
def custody(monkeypatch, rsa_keys):
    """Exercise the real envelope format using cryptographic fake operations."""
    calls = []

    class Wrapper:
        """Minimal hardware boundary fake with authentic OAEP tamper rejection."""

        def __init__(self, provider, key_id):
            """Record the exact version selected by production dispatch."""
            assert provider == "azure-key-vault"
            self.key_id = key_id

        def wrap(self, value):
            """Encrypt the bound payload using a disposable RSA public key."""
            calls.append(("wrap", self.key_id))
            return rsa_keys[self.key_id].public_key().encrypt(value, padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

        def unwrap(self, value):
            """Reject changed ciphertext instead of accepting a dummy fixture."""
            calls.append(("unwrap", self.key_id))
            return rsa_keys[self.key_id].decrypt(value, padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

        def close(self):
            """No provider connections exist in the fake."""

    monkeypatch.setattr(hsm, "wrapper", Wrapper)
    return calls


@pytest.fixture
def install(tmp_path, monkeypatch, custody):
    """Create a running, non-HSM hub with only temporary encrypted stores."""
    for name in ("LM_HSM_KEYRING", "LM_HSM_CONTEXT", "LM_HSM_KEYRING_SHA256",
                 "LM_FERNET_KEY_KV_SECRET", "LM_DROP_FERNET_KEY_ENV"):
        monkeypatch.setenv(name, "")
    current, previous = (Fernet.generate_key().decode() for _ in range(2))
    monkeypatch.setenv("LM_FERNET_KEY", current)
    monkeypatch.setenv("LM_FERNET_KEY_PREVIOUS", previous)
    instance = encryption.HubEncryption()
    monkeypatch.setattr(encryption, "hub_encryption", instance)
    monkeypatch.setattr(hsm_setup, "hub_encryption", instance)
    monkeypatch.setattr(hsm_routes, "hub_encryption", instance)
    state = SimpleNamespace(data_dir=str(tmp_path), system_path=str(tmp_path / "system.json"),
                            tenants_path=str(tmp_path / "tenants.json"), system_state={})
    manager = SimpleNamespace(**{key: str(tmp_path / name) for key, name in (
        ("storage_path", "keys.json"), ("hub_secret_path", "hub_secret.json"),
        ("recovery_root_path", "hub_recovery_root.json"))})
    for name in ("system.json", "tenants.json", "keys.json", "hub_secret.json", "hub_recovery_root.json"):
        (tmp_path / name).write_bytes(instance.encrypt("{}"))
    env = tmp_path / ".env"
    env.write_text(f"# keep this\nLM_FERNET_KEY={current}\nexport LM_FERNET_KEY_PREVIOUS='{previous}'\n"
                   f"LM_FERNET_KEY={current}\nOTHER=value\n")
    monkeypatch.setattr(hsm_setup, "_env_candidates", lambda: [str(env)])
    return SimpleNamespace(hub=SimpleNamespace(state=state, key_manager=manager),
                           encryption=instance, env=env, key=current, previous=previous)


def _activate(install):
    """Use production preparation/commit to enable the disposable installation."""
    plan = hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    hsm_setup.commit(plan, lambda: None)
    return plan


def test_hsm_boot_preserves_data_and_previous_keys_but_has_no_legacy(install, custody):
    """Unwrap only at startup; normal data operations require no provider."""
    token = install.encryption.encrypt("current state")
    previous_token = Fernet(install.previous.encode()).encrypt(b"old state")
    legacy = install.encryption._legacy_fernet.encrypt(b"weak state")
    _activate(install)
    boot = encryption.HubEncryption()
    count = len(custody)
    assert boot.decrypt(token) == "current state"
    assert boot.decrypt(previous_token) == "old state"
    assert len(custody) == count
    with pytest.raises(InvalidToken):
        boot.decrypt(legacy)
    assert not encryption.plaintext_fallback_allowed()
    with pytest.raises(InvalidToken):
        install.encryption.decrypt(legacy)


@pytest.mark.parametrize("variable", ["LM_FERNET_KEY", "LM_FERNET_KEY_PREVIOUS", "LM_FERNET_KEY_KV_SECRET"])
def test_hsm_boot_rejects_raw_sources_even_when_hsm_available(install, monkeypatch, variable):
    """An old environment source cannot silently defeat the custody setting."""
    _activate(install)
    monkeypatch.setenv(variable, install.key)
    with pytest.raises(hsm.HSMError, match="forbids raw-key"):
        encryption.HubEncryption()


def test_unavailable_hsm_fails_new_boot_but_running_hub_continues(install, monkeypatch):
    """Startup dependency and continued in-memory operation are distinct."""
    _activate(install)
    boot = encryption.HubEncryption()
    token = boot.encrypt("available")

    def offline(*args):
        """Simulate a policy/network outage without a real request."""
        raise hsm.HSMError("unavailable")

    monkeypatch.setattr(hsm, "wrapper", offline)
    assert boot.decrypt(token) == "available"
    with pytest.raises(hsm.HSMError, match="unavailable"):
        encryption.HubEncryption()


@pytest.mark.parametrize("damage", ["digest", "context", "missing", "corrupt", "reordered"])
def test_boot_rejects_changed_or_missing_keyring(install, damage, monkeypatch):
    """Pinning and encrypted binding reject damaged/reordered metadata."""
    plan = _activate(install)
    path = Path(plan["target"])
    document = json.loads(path.read_text())
    if damage == "missing":
        path.unlink()
    elif damage == "context":
        monkeypatch.setenv("LM_HSM_CONTEXT", "b" * 32)
    elif damage == "digest":
        monkeypatch.setenv("LM_HSM_KEYRING_SHA256", "0" * 64)
    else:
        if damage == "reordered":
            document["keys"].reverse()
        else:
            raw = bytearray(base64.b64decode(document["keys"][0]["wrapped"]))
            raw[-1] ^= 1
            document["keys"][0]["wrapped"] = base64.b64encode(raw).decode()
        path.write_text(json.dumps(document))
        monkeypatch.setenv("LM_HSM_KEYRING_SHA256", hsm.keyring_digest(document))
    with pytest.raises(hsm.HSMError):
        encryption.HubEncryption()


def test_activation_does_not_change_ciphertext_or_keys_and_removes_duplicate_raw_vars(install):
    """Only boot custody changes; old login/state encryption material is preserved."""
    path = Path(install.hub.state.system_path)
    original = path.read_bytes()
    plan = _activate(install)
    assert path.read_bytes() == original
    assert install.encryption.primary_key() == install.key
    text = install.env.read_text()
    assert install.key not in text and install.previous not in text
    assert "# keep this" in text and "OTHER=value" in text
    assert not any(name in os.environ for name in ("LM_FERNET_KEY", "LM_FERNET_KEY_PREVIOUS"))
    assert install.key not in Path(plan["target"]).read_text()
    assert Path(plan["target"]).stat().st_mode & 0o777 == 0o600
    assert install.env.stat().st_mode & 0o777 == 0o600
    assert encryption.HubEncryption().primary_key() == install.key


def test_kek_rewrap_changes_only_wrapping_metadata(install):
    """A new KEK version neither rotates the DEK nor invalidates old ciphertext."""
    _activate(install)
    token = install.encryption.encrypt("unchanged")
    context = install.encryption.hsm_keyring["context"]
    plan = hsm_setup.prepare(install.hub, "azure-key-vault", NEXT_ID)
    hsm_setup.commit(plan, lambda: None)
    assert install.encryption.hsm_keyring["context"] == context
    assert encryption.HubEncryption().decrypt(token) == "unchanged"
    assert install.encryption.primary_key() == install.key


@pytest.mark.parametrize("failure", ["concurrent-env", "reauthorization", "env-replace"])
def test_failed_activation_leaves_boot_and_ciphertext_unchanged(install, monkeypatch, failure):
    """Failures before the single boot-config commit cannot strand existing data."""
    before = install.env.read_bytes()
    original = Path(install.hub.state.system_path).read_bytes()
    plan = hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    authorize = lambda: None
    if failure == "concurrent-env":
        install.env.write_bytes(before + b"CONCURRENT=keep\n")
    elif failure == "reauthorization":
        def authorize():
            """Simulate a revoked initiating session at the commit boundary."""
            raise PermissionError("revoked")
    else:
        replace = hsm_setup.os.replace

        def failed_replace(source, destination):
            """Fail only the env pointer swap, after staging succeeds."""
            if destination == str(install.env):
                raise OSError("disk failure")
            return replace(source, destination)

        monkeypatch.setattr(hsm_setup.os, "replace", failed_replace)
    with pytest.raises((hsm.HSMError, PermissionError, OSError)):
        hsm_setup.commit(plan, authorize)
    expected = before + b"CONCURRENT=keep\n" if failure == "concurrent-env" else before
    assert install.env.read_bytes() == expected
    assert Path(install.hub.state.system_path).read_bytes() == original
    assert not hsm.enabled() and not install.encryption.hsm_keyring
    assert not any(Path(path).exists() for path in plan["staged"])
    if failure == "env-replace":
        assert not Path(plan["target"]).exists()


def test_plaintext_or_legacy_critical_store_blocks_activation_before_any_write(install):
    """Do not enable a decrypt chain that would strand an old critical store."""
    path = Path(install.hub.key_manager.hub_secret_path)
    path.write_bytes(install.encryption._legacy_fernet.encrypt(b'["old secret"]'))
    before = install.env.read_bytes()
    with pytest.raises(hsm.HSMError, match="Migrate plaintext/legacy"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    assert install.env.read_bytes() == before
    assert not list(install.env.parent.glob(".hsm-*"))


@pytest.mark.parametrize("location", ["live", "system", "mailbox", "compressed", "wrapped", "raw-wrapped"])
def test_nested_legacy_dependencies_block_activation_without_writes(install, location):
    """Strong outer encryption cannot conceal an inner weak-key dependency."""
    token = install.encryption._legacy_fernet.encrypt(b"old credential").decode()
    nested = {"notifications": {"smtp_password_enc": token}}
    if location == "wrapped":
        nested = {"blob": install.encryption.encrypt(json.dumps(nested)).decode()}
    elif location == "raw-wrapped":
        nested = {"blob": install.encryption.encrypt(token).decode()}
    if location == "live":
        install.hub.state.system_state = nested
    elif location == "system":
        Path(install.hub.state.system_path).write_bytes(install.encryption.encrypt(json.dumps(nested)))
    elif location in {"mailbox", "wrapped", "raw-wrapped"}:
        (install.env.parent / "mailbox.json").write_bytes(install.encryption.encrypt(json.dumps(nested)))
    else:
        raw = zlib.compress(json.dumps(nested).encode())
        (install.env.parent / ("llm_api_tokens_" + "b" * 32 + ".enc")).write_bytes(
            install.encryption.fernet.encrypt(raw))
    before = install.env.read_bytes()
    with pytest.raises(hsm.HSMError, match="nested legacy"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    assert install.env.read_bytes() == before
    assert not list(install.env.parent.glob(".hsm-*"))


@pytest.mark.parametrize("record", [
    {"store": "kv", "kv_name": "opaque-reference"},
    {"mode": "hub", "kv_name": "opaque-reference"},
    {"backend": ["azure", "https://example.vault.azure.net"], "generation": "b" * 32},
])
def test_unverified_remote_dependencies_block_only_initial_activation(install, record):
    """No plaintext or migration override may hide uninspected remote tokens."""
    install.hub.state.system_state = {"nested": [record]}
    with pytest.raises(hsm.HSMError, match="Unverified remote"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    install.hub.state.system_state = {}
    _activate(install)
    install.hub.state.system_state = {"nested": [record]}
    hsm_setup.prepare(install.hub, "azure-key-vault", NEXT_ID)


def test_strong_previous_psk_and_unrelated_nested_values_remain_eligible(install):
    """Only authenticated legacy dependencies or unknown remote custody block."""
    psk = Fernet(Fernet.generate_key()).encrypt(b"human-only").decode()
    install.hub.state.system_state = {
        "current": install.encryption.encrypt('{"value": "current"}').decode(),
        "previous": Fernet(install.previous.encode()).encrypt(b"previous secret").decode(),
        "psk": {"mode": "psk", "store": "kv", "kv_name": "opaque-reference", "blob": psk},
        "plain": "gAAAAinvalid",
    }
    _activate(install)


def test_activation_preserves_actual_opaque_hub_generated_secret_values(install, monkeypatch):
    """Raw string secret payloads are valid even when they contain token-like text."""
    import hub_secret_store
    monkeypatch.setattr(hub_secret_store, "hub_encryption", install.encryption)
    monkeypatch.setattr(hub_secret_store, "vault_on", lambda hub: False)
    blobs, record = {}, {}
    value = "opaque prefix " + install.encryption._legacy_fernet.encrypt(b"text, not a dependency").decode()
    asyncio.run(hub_secret_store.put(install.hub, blobs, "generated", record, value, "unused-"))
    install.hub.state.system_state = {"generated": {"blobs": blobs, "record": record}}
    assert asyncio.run(hub_secret_store.get(install.hub, blobs, "generated", record)) == value
    _activate(install)
    assert asyncio.run(hub_secret_store.get(install.hub, blobs, "generated", record)) == value


def test_dependency_scan_depth_limit_is_not_a_clean_result(install):
    """Uninspected deep values cannot count as a safe migration."""
    nested = {}
    for _ in range(70):
        nested = {"child": nested}
    install.hub.state.system_state = nested
    with pytest.raises(hsm.HSMError, match="scan limit"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)


def test_dependency_scan_node_and_compressed_byte_limits_fail_closed(install, monkeypatch):
    """Bounds cannot turn uninspected encrypted data into activation approval."""
    monkeypatch.setattr(hsm_setup, "_MAX_SCAN_NODES", 2)
    with pytest.raises(hsm.HSMError, match="scan limit"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    monkeypatch.setattr(hsm_setup, "_MAX_SCAN_NODES", 1_000_000)
    monkeypatch.setattr(hsm_setup, "_MAX_SCAN_BYTES", 1024)
    token = install.encryption.fernet.encrypt(zlib.compress(b"x" * 2048))
    (install.env.parent / "api_tokens_active.enc").write_bytes(token)
    with pytest.raises(hsm.HSMError, match="compressed state"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)


def test_remote_token_pointer_and_unknown_legacy_store_block_activation(install):
    """Top-level durable state is inspected beyond the original critical files."""
    path = install.env.parent / "llm_api_tokens_store.json"
    path.write_text(json.dumps({"backend": ["oci", "region:vault"], "generation": "b" * 32}))
    with pytest.raises(hsm.HSMError, match="remote API token store"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    path.unlink()
    path = install.env.parent / "other_store.enc"
    path.write_bytes(install.encryption._legacy_fernet.encrypt(b"persistent state"))
    with pytest.raises(hsm.HSMError, match="nested legacy"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)


@pytest.mark.parametrize("dependency", ["legacy", "remote", "strong"])
def test_utf8_local_json_dependencies_are_inspected(install, dependency):
    """A non-ASCII display name must not hide a token or remote pointer."""
    data = {"display_name": "\u00e9"}
    if dependency == "legacy":
        data["blob"] = install.encryption._legacy_fernet.encrypt(b"old value").decode()
    elif dependency == "remote":
        data.update({"backend": ["azure", "example"], "generation": "b" * 32})
    else:
        data["blob"] = install.encryption.encrypt("strong value").decode()
    (install.env.parent / "other_store.json").write_text(json.dumps(data, ensure_ascii=False))
    if dependency == "strong":
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    else:
        with pytest.raises(hsm.HSMError, match="nested legacy|remote API token store"):
            hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)


@pytest.mark.parametrize("suffix", [".json", ".enc"])
@pytest.mark.parametrize("raw", [b"\xff\x80malformed", b"not-json-or-fernet", b""])
def test_uninspectable_local_stores_block_initial_activation(install, suffix, raw):
    """Invalid binary or text cannot be counted as verified local state."""
    (install.env.parent / ("other_store" + suffix)).write_bytes(raw)
    before = install.env.read_bytes()
    with pytest.raises(hsm.HSMError, match="Cannot inspect"):
        hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    assert install.env.read_bytes() == before
    assert not list(install.env.parent.glob(".hsm-*"))


def test_commit_rechecks_nested_dependencies_after_provider_work(install):
    """A state change while wrapping cannot bypass the local eligibility check."""
    plan = hsm_setup.prepare(install.hub, "azure-key-vault", KEY_ID)
    install.hub.state.system_state = {
        "blob": install.encryption._legacy_fernet.encrypt(b"newly restored old value").decode()}
    before = install.env.read_bytes()
    with pytest.raises(hsm.HSMError, match="nested legacy"):
        hsm_setup.commit(plan, lambda: None)
    assert install.env.read_bytes() == before
    assert not list(install.env.parent.glob(".hsm-*"))


def test_hsm_mode_blocks_raw_escrow_and_env_only_rotation(install):
    """Neither an existing DR button nor the old CLI can bypass custody."""
    _activate(install)
    assert "fernet_key" not in key_vault._backup_encryption()
    with pytest.raises(key_vault.KeyVaultError, match="forbids raw"):
        asyncio.run(key_vault.do_push_fernet(install.hub))
    with pytest.raises(RuntimeError, match="HSM mode"):
        rotate(str(install.env.parent), str(install.env), True, False, allow_key_vault=True)


def test_hsm_rotation_guard_also_checks_stopped_hub_env_file(install, monkeypatch):
    """A stopped hub cannot be rotated through a shell lacking its HSM vars."""
    _activate(install)
    monkeypatch.delenv("LM_HSM_KEYRING")
    with pytest.raises(RuntimeError, match="HSM mode"):
        rotate(str(install.env.parent), str(install.env), True, False)


def _client(install, permissions=None, session=None):
    """Mount real HSM routes with a mutable session for revocation tests."""
    if session is None:
        session = {"user_id": "operator", "sid": "session",
                   "user": {"permissions": permissions or {"admin": True}}}
    ctx = SimpleNamespace(_session_user=lambda request: session or None,
                          _is_admin=lambda s: bool(s["user"]["permissions"].get("admin")))
    app = FastAPI()
    hsm_routes.register(app, install.hub, ctx)
    return TestClient(app, base_url="https://testserver"), session


@pytest.mark.parametrize("session,code", [
    ({}, 401),
    ({"user": {"permissions": {"tenant_admin": True}}}, 403),
    ({"user": {"permissions": {"admin": True, "read_only": True}}}, 403),
    ({"user": {"permissions": {"admin": True}}, "api_token": True}, 403),
    ({"user": {"permissions": {"admin": True}}, "impersonator": "someone"}, 403),
])
def test_all_hsm_routes_require_writable_interactive_global_admin(install, session, code):
    """Do not rely only on an outer middleware for hub-wide custody actions."""
    client, _ = _client(install, session=session)
    for path in ("", "/recovery"):
        assert client.get("/setup/key-vault/hsm" + path).status_code == code
    for path in ("/test", "/activate"):
        assert client.post("/setup/key-vault/hsm" + path, headers=HEADERS, json={}).status_code == code


@pytest.mark.parametrize("origin", ["", "https://other.example", "https://sibling.testserver", "http://testserver", "https://["])
def test_hsm_writes_require_exact_https_origin(install, origin):
    """Same-site siblings and missing Origin cannot cause a custody change."""
    client, _ = _client(install)
    for path in ("/test", "/activate"):
        assert client.post("/setup/key-vault/hsm" + path,
                           headers={"Origin": origin}, json={}).status_code == 403
    assert not hsm.enabled()


def test_hsm_api_activation_and_recovery_never_return_data_keys(install):
    """Exercise actual provider, filesystem cutover, status and download endpoints."""
    client, _ = _client(install)
    payload = {"provider": "azure-key-vault", "key_id": KEY_ID}
    assert client.post("/setup/key-vault/hsm/test", headers=HEADERS, json=payload).status_code == 200
    assert not hsm.enabled()
    assert client.post("/setup/key-vault/hsm/activate", headers=HEADERS, json=payload).status_code == 400
    payload["confirm"] = "activate-hsm"
    response = client.post("/setup/key-vault/hsm/activate", headers=HEADERS, json=payload)
    assert response.status_code == 200, response.text
    assert response.json()["restart_required"]
    assert client.get("/setup/key-vault/hsm").json()["active"]
    for response in (response, client.get("/setup/key-vault/hsm"), client.get("/setup/key-vault/hsm/recovery")):
        assert install.key not in response.text and install.previous not in response.text
    assert encryption.HubEncryption().primary_key() == install.key


def test_activation_rechecks_demoted_session_after_provider_work(install, monkeypatch):
    """Provider latency cannot let a now-demoted operator publish boot changes."""
    client, session = _client(install)
    prepare = hsm_setup.prepare
    before = install.env.read_bytes()

    def demoted(*args):
        """Demote after legitimate preparation but before publication."""
        plan = prepare(*args)
        session["user"]["permissions"]["admin"] = False
        return plan

    monkeypatch.setattr(hsm_setup, "prepare", demoted)
    response = client.post("/setup/key-vault/hsm/activate", headers=HEADERS,
                           json={"provider": "azure-key-vault", "key_id": KEY_ID, "confirm": "activate-hsm"})
    assert response.status_code == 403
    assert install.env.read_bytes() == before and not hsm.enabled()
    assert not list(install.env.parent.glob(".hsm-stage-*"))


def test_oidc_cookie_survives_hsm_activation_and_rewrap(install, monkeypatch):
    """A custody change must not invalidate an in-flight Fernet-signed login."""
    from security.oidc import sign_state_cookie, verify_state_cookie
    monkeypatch.delenv("LM_OIDC_STATE_SECRET", raising=False)
    cookie = sign_state_cookie(install.hub, "state", "nonce", "verifier", "https://example.test/auth")
    _activate(install)
    plan = hsm_setup.prepare(install.hub, "azure-key-vault", NEXT_ID)
    hsm_setup.commit(plan, lambda: None)
    assert verify_state_cookie(install.hub, cookie) == (
        "state", "nonce", "verifier", "https://example.test/auth")


def test_hsm_min_backup_recovery_uses_wrapped_keys_without_raw_export(install, monkeypatch, tmp_path):
    """Build/restore the real bootstrap bundle with entirely disposable paths."""
    from security import oidc, mtls_ca
    monkeypatch.setattr(oidc, "get_oidc_config", lambda hub: SimpleNamespace(cert_path="", key_path=""))
    monkeypatch.setattr(mtls_ca, "CA_CERT_PATH", str(tmp_path / "no-ca"))
    monkeypatch.setattr(mtls_ca, "CA_KEY_PATH", str(tmp_path / "no-key"))
    _activate(install)
    backup = key_vault.build_min_backup(install.hub)
    bundle = json.loads(backup)
    assert "fernet_key" not in bundle
    assert install.key.encode() not in backup and install.previous.encode() not in backup
    saved = []
    install.hub.state.save_state = lambda: saved.append(True)
    result = key_vault.apply_min_backup(install.hub, bundle)
    assert saved and result["hsm_keyring_present"] and result["fernet_key"] == ""


def test_hsm_restore_rejects_mismatched_keys_before_modifying_state(install):
    """A valid but unrelated wrapped keyring cannot strand the destination hub."""
    _activate(install)
    document = hsm.wrap_keyring([Fernet.generate_key().decode()], "azure-key-vault",
                               KEY_ID, install.encryption.hsm_keyring["context"])
    before = json.dumps(install.hub.state.system_state)
    with pytest.raises(key_vault.KeyVaultError, match="differ"):
        key_vault.apply_min_backup(install.hub, {"kind": "lm-min-backup",
                                  "hsm_keyring": document, "users": {"replacement": {}}})
    assert json.dumps(install.hub.state.system_state) == before


@pytest.mark.parametrize("text", ["not-json", "null", "[]"])
def test_invalid_hsm_json_is_a_client_error(install, text):
    """Reject malformed bodies without provider or file side effects."""
    client, _ = _client(install)
    response = client.post("/setup/key-vault/hsm/test", content=text,
                           headers={**HEADERS, "Content-Type": "application/json"})
    assert response.status_code == 400
    assert not hsm.enabled()


@pytest.mark.parametrize("key_id", [
    "http://example.test/keys/name/" + "1" * 32,
    "https://127.0.0.1/keys/name/" + "1" * 32,
    "https://example.test/keys/name",
    KEY_ID + "?redirect=other",
    KEY_ID.replace("example.", "user:password@example."),
])
def test_key_reference_validation_precedes_network_access(key_id):
    """No plaintext, internal literal, credential-bearing or unversioned URLs."""
    with pytest.raises(hsm.HSMError):
        hsm.validate_key_id(key_id)


@pytest.mark.parametrize("store", ["hub-secret", "recovery-root", "spoke-keys", "state"])
@pytest.mark.parametrize("damaged", [b'{"plaintext": "not permitted in HSM mode"}', b""])
def test_hsm_read_failures_never_overwrite_existing_critical_state(install, monkeypatch, store, damaged):
    """Wrong/corrupt state must raise, not regenerate identities or empty state."""
    from security.key_manager import KeyManager
    import security.key_manager as key_manager
    import state.manager as state_manager
    _activate(install)
    monkeypatch.setattr(key_manager, "hub_encryption", install.encryption)
    monkeypatch.setattr(state_manager, "hub_encryption", install.encryption)
    if store == "state":
        path = Path(install.hub.state.system_path)
        obj = state_manager.StateManager.__new__(state_manager.StateManager)
        load = lambda: obj._load_file(str(path))
    else:
        obj = KeyManager.__new__(KeyManager)
        obj.__dict__.update(vars(install.hub.key_manager), keys={}, history={})
        if store == "hub-secret":
            path = Path(obj.hub_secret_path)
            load = obj._load_or_generate_hub_secrets
        elif store == "recovery-root":
            path = Path(obj.recovery_root_path)
            load = obj._load_or_generate_recovery_root
        else:
            path = Path(obj.storage_path)
            load = obj.load_keys
    path.write_bytes(damaged)
    with pytest.raises(hsm.HSMError):
        load()
    assert path.read_bytes() == damaged


def test_fresh_hsm_process_boots_without_any_raw_key_source(install, rsa_keys, tmp_path):
    """Exercise import-time bootstrap, not just another object in a warm process."""
    from cryptography.hazmat.primitives import serialization
    plan = _activate(install)
    private = tmp_path / "disposable-provider.pem"
    private.write_bytes(rsa_keys[KEY_ID].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    private.chmod(0o600)
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("LM_", "AZURE_", "OCI_"))}
    environment.update(plan["updates"])
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    script = """
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from security import hsm
private = serialization.load_pem_private_key(Path(sys.argv[1]).read_bytes(), password=None)
class Wrapper:
    def unwrap(self, value):
        return private.decrypt(value, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    def close(self):
        pass
hsm.wrapper = lambda *args: Wrapper()
from security.encryption import hub_encryption
assert hub_encryption.decrypt(hub_encryption.encrypt("fresh boot")) == "fresh boot"
"""
    result = subprocess.run([sys.executable, "-c", script, str(private)],
                            env=environment, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr


def test_standalone_encryption_import_remains_supported(install):
    """The existing standalone rotator can still import the flat encryption module."""
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("LM_", "AZURE_", "OCI_"))}
    environment["LM_FERNET_KEY"] = Fernet.generate_key().decode()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src/security")
    result = subprocess.run([sys.executable, "-c",
                             "from encryption import hub_encryption; assert hub_encryption.decrypt(hub_encryption.encrypt('ok')) == 'ok'"],
                            env=environment, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
