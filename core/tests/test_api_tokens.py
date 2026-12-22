"""Tests for api_tokens — Bearer access + refresh-token rotation.

Covers: issue → bearer resolve, seamless rotation (old access dies, new works),
single-use refresh with family-revoke on reuse, list/revoke, and per-user
invalidation. Uses a throwaway hub whose state.data_dir is a tmp path.
"""
import asyncio
import json
import os
import secrets
import sys
import threading
import types

import pytest
from cryptography.fernet import InvalidToken

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import api_token_recovery  # noqa: E402
import api_token_store  # noqa: E402
import api_tokens  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_token_globals():
    """Keep durable-store test state from leaking into other test modules."""
    yield
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    api_tokens._durable_enabled = False
    api_tokens._durable_store = None
    api_tokens._normal_store = None
    api_tokens._durable_lock = None
    api_tokens._identity_lock = None
    api_tokens._identity_loop = None


class _State:
    def __init__(self, d):
        self.data_dir = d

    def tenant_key(self, tenant):
        from access import match_tenant_id
        return match_tenant_id(tenant, {"lab-a", "lab-b"})


class _Hub:
    def __init__(self, d):
        self.state = _State(d)


def _fresh(tmp_path):
    """Clear the module-global stores (shared across tests) + a tmp hub."""
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    api_tokens._durable_enabled = False
    api_tokens._durable_store = None
    api_tokens._normal_store = None
    api_tokens._durable_lock = None
    api_tokens._identity_lock = None
    api_tokens._identity_loop = None
    return _Hub(str(tmp_path))


def _req(token):
    return types.SimpleNamespace(headers={"Authorization": f"Bearer {token}"})


def _llm_req(token):
    return types.SimpleNamespace(headers={"Authorization": f"Bearer {token}"},
                                 url=types.SimpleNamespace(path="/api/llm/openai/lab-a/v1/models"))


def _authorize(user_id):
    """Return a stand-in for the route's in-lock authorization check."""
    return lambda *_args: (user_id, {"user_id": user_id})


def test_issue_and_bearer_resolve(tmp_path):
    hub = _fresh(tmp_path)
    access, refresh, ttl = api_tokens.issue_pair(
        hub, "alice", {"user_id": "alice", "permissions": {"admin": True}}, "test")
    assert ttl == api_tokens.ACCESS_TTL_S
    sess = api_tokens.bearer_session(_req(access))
    assert sess and sess["user_id"] == "alice" and sess["api_token"] is True
    # permissions travel with the token
    assert sess["user"]["permissions"] == {"admin": True}
    # a bogus token resolves to nothing
    assert api_tokens.bearer_session(_req("nope")) is None
    assert api_tokens.bearer_session(types.SimpleNamespace(headers={})) is None


def test_secret_fields_stripped_from_snapshot(tmp_path):
    hub = _fresh(tmp_path)
    access, _r, _t = api_tokens.issue_pair(
        hub, "dave", {"user_id": "dave", "password_hash": "SECRET", "permissions": {}}, "t")
    sess = api_tokens.bearer_session(_req(access))
    assert "password_hash" not in sess["user"]  # never persisted into a token


def test_refresh_rotation(tmp_path):
    hub = _fresh(tmp_path)
    access, refresh, _ = api_tokens.issue_pair(hub, "bob", {"user_id": "bob"}, "t")
    pair = api_tokens.refresh(hub, refresh)
    assert pair
    new_access, new_refresh, _ = pair
    # old access is invalidated by the rotation; new access works
    assert api_tokens.bearer_session(_req(access)) is None
    assert api_tokens.bearer_session(_req(new_access)) is not None
    assert new_refresh != refresh


def test_refresh_reuse_revokes_family(tmp_path):
    hub = _fresh(tmp_path)
    _a, refresh, _ = api_tokens.issue_pair(hub, "bob", {"user_id": "bob"}, "t")
    new_access, _new_refresh, _ = api_tokens.refresh(hub, refresh)
    assert api_tokens.bearer_session(_req(new_access)) is not None
    # Reusing the ALREADY-rotated refresh token is a theft signal → whole family
    # revoked (the just-issued access token dies too).
    assert api_tokens.refresh(hub, refresh) is None
    assert api_tokens.bearer_session(_req(new_access)) is None


def test_list_and_revoke(tmp_path):
    hub = _fresh(tmp_path)
    access, _r, _t = api_tokens.issue_pair(hub, "carol", {"user_id": "carol"}, "mytoken")
    toks = api_tokens.list_tokens("carol")
    assert len(toks) == 1 and toks[0]["name"] == "mytoken"
    assert api_tokens.revoke(hub, "carol", toks[0]["id"]) is True
    assert api_tokens.list_tokens("carol") == []
    assert api_tokens.bearer_session(_req(access)) is None  # dead after revoke
    # revoking someone else's / a missing id → False
    assert api_tokens.revoke(hub, "carol", "does-not-exist") is False


def test_invalidate_user(tmp_path):
    hub = _fresh(tmp_path)
    a1, _r1, _ = api_tokens.issue_pair(hub, "erin", {"user_id": "erin"}, "one")
    a2, _r2, _ = api_tokens.issue_pair(hub, "erin", {"user_id": "erin"}, "two")
    a_other, _ro, _ = api_tokens.issue_pair(hub, "frank", {"user_id": "frank"}, "x")
    assert api_tokens.invalidate_user(hub, "erin") == 2
    assert api_tokens.bearer_session(_req(a1)) is None
    assert api_tokens.bearer_session(_req(a2)) is None
    assert api_tokens.bearer_session(_req(a_other)) is not None  # other user untouched


def test_persist_and_load(tmp_path):
    hub = _fresh(tmp_path)
    access, refresh, _ = api_tokens.issue_pair(hub, "gina", {"user_id": "gina"}, "t")
    # wipe in-memory, reload from disk → tokens still resolve
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    api_tokens.load(hub)
    assert api_tokens.bearer_session(_req(access)) is not None
    assert api_tokens.refresh(hub, refresh) is not None


def test_a_token_minted_with_blank_grants_resolves_without_them(tmp_path):
    # A token snapshot from before the routes refused blank grants.
    hub = _fresh(tmp_path)
    access, _r, _t = api_tokens.issue_pair(
        hub, "gail", {"user_id": "gail", "tenants": [" ", "acme"], "tenant_id": " "}, "t")
    user = api_tokens.bearer_session(_req(access))["user"]
    assert (user["tenants"], user["tenant_id"]) == (["acme"], "acme")


def test_recovery_marker_is_durable_and_contains_only_operation_ids(tmp_path):
    path = str(tmp_path / "recovery.json")
    operation, family = "a" * 32, "b" * 16
    api_token_recovery.write(path, operation, [family, family])
    assert api_token_recovery.read(path) == {"operation": operation, "families": [family]}
    assert os.stat(path).st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        api_token_recovery.clear(path, "c" * 32)
    assert api_token_recovery.read(path)["operation"] == operation
    api_token_recovery.clear(path, operation)
    assert api_token_recovery.read(path) is None


def test_recovery_marker_rejects_corruption_and_non_id_data(tmp_path):
    path = tmp_path / "recovery.json"
    path.write_text('{"operation":')
    with pytest.raises(ValueError):
        api_token_recovery.read(str(path))
    with pytest.raises(ValueError):
        api_token_recovery.write(str(path), "a" * 32, ["not-a-family-id"])
    with pytest.raises(ValueError):
        api_token_recovery.write(str(path), "a" * 32, ["b" * 64])


def test_token_state_local_storage_is_encrypted_and_rejects_corruption(tmp_path):
    path = str(tmp_path / "tokens")
    state = {"access": {"a" * 64: {"family": "b" * 16}}, "refresh": {}}
    api_token_store.write_local(path, state)
    assert api_token_store.read_local(path) == state
    with open(path, encoding="ascii") as handle:
        assert "a" * 64 not in handle.read()
    assert os.stat(path).st_mode & 0o777 == 0o600
    with open(path, "w", encoding="ascii") as handle:
        handle.write("corrupt")
    with pytest.raises(InvalidToken):
        api_token_store.read_local(path)


@pytest.mark.asyncio
async def test_token_vault_write_requires_exact_readback(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {
        "key_vault": {"enabled": True, "vault_url": "https://vault.example"}}}
    values = []

    async def put(_hub, _name, value, **_kwargs):
        values.append(value)

    async def old_value(_hub, _name):
        return "old-readable-value"

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", old_value)
    binding = api_token_store.backend(hub)
    with pytest.raises(RuntimeError, match="could not be confirmed"):
        await api_token_store.write_cloud(hub, binding, "test", {"access": {}},
                                          attempts=1, delay=0)

    async def new_value(_hub, _name):
        return values[-1]

    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", new_value)
    await api_token_store.write_cloud(hub, binding, "test", {"access": {}},
                                      attempts=1, delay=0)
    assert await api_token_store.read_cloud(hub, binding, "test") == {"access": {}}
    hub.state.system_state["global_config"]["key_vault"]["enabled"] = False
    with pytest.raises(RuntimeError, match="configuration changed"):
        await api_token_store.read_cloud(hub, binding, "test")


@pytest.mark.asyncio
async def test_oversized_azure_token_snapshot_is_not_written(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {
        "key_vault": {"enabled": True, "vault_url": "https://vault.example"}}}
    called = False

    async def put(*_args, **_kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    with pytest.raises(ValueError, match="size limit"):
        await api_token_store.write_cloud(
            hub, api_token_store.backend(hub), "test", {"data": secrets.token_hex(25000)})
    assert not called


def test_oci_snapshot_size_accounts_for_base64_transport():
    blob = "x" * 20000
    api_token_store._check_snapshot_size(("azure", "vault"), blob)
    with pytest.raises(ValueError, match="size limit"):
        api_token_store._check_snapshot_size(("oci", "vault"), blob)


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["azure", "oci"])
async def test_oversized_mutation_preserves_existing_tokens(tmp_path, monkeypatch, provider):
    hub = _fresh(tmp_path)
    if provider == "azure":
        config = {"key_vault": {"enabled": True, "vault_url": "https://vault.example"}}
    else:
        config = {"oci_vault": {"enabled": True, "region": "region", "vault_id": "vault"}}
    hub.state.system_state = {"global_config": config}
    values = {}

    async def put(_hub, name, value, **_kwargs):
        values[name] = value

    async def get(_hub, name):
        return values.get(name)

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", get)
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    before = api_tokens.list_tokens("alice")
    writes = len(values)
    limit = api_token_store._VAULT_SECRET_LIMIT
    monkeypatch.setattr(api_token_store, "_VAULT_SECRET_LIMIT", 0)
    with pytest.raises(ValueError, match="size limit"):
        await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    assert api_tokens._durable_store.ready
    assert api_tokens.list_tokens("alice") == before
    assert api_tokens.bearer_session(_req(access))
    assert api_tokens.bearer_session(_llm_req(key))
    assert len(values) == writes
    assert not (tmp_path / "llm_api_tokens_recovery.json").exists()
    monkeypatch.setattr(api_token_store, "_VAULT_SECRET_LIMIT", limit)
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access))
    assert api_tokens.bearer_session(_llm_req(key))
    assert api_tokens.list_tokens("alice") == before


@pytest.mark.asyncio
async def test_cancelled_preflight_restores_existing_token_state(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    before = api_tokens.list_tokens("alice")
    started, release = threading.Event(), threading.Event()
    validate = api_token_store._validate_snapshot

    def blocked_validate(state):
        started.set()
        if not release.wait(5):
            raise RuntimeError("test preflight was not released")
        return validate(state)

    monkeypatch.setattr(api_token_store, "_validate_snapshot", blocked_validate)
    task = asyncio.create_task(api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a"))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        assert api_tokens.bearer_session(_llm_req(key)) is None
        assert api_tokens.bearer_session(_req(access))
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()
    assert api_tokens._durable_store.ready
    assert api_tokens.bearer_session(_req(access))
    assert api_tokens.bearer_session(_llm_req(key))
    assert api_tokens.list_tokens("alice") == before
    assert not (tmp_path / "llm_api_tokens_recovery.json").exists()


def test_token_vault_configuration_fails_closed(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    assert api_token_store.backend(hub) == ("local", "")
    hub.state.system_state["global_config"]["key_vault"] = {"enabled": True}
    with pytest.raises(RuntimeError, match="not configured"):
        api_token_store.backend(hub)
    hub.state.system_state["global_config"]["oci_vault"] = {"enabled": True}
    with pytest.raises(RuntimeError, match="multiple"):
        api_token_store.backend(hub)


@pytest.mark.asyncio
async def test_durable_store_migrates_plaintext_and_recovers_revocation(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    family = "a" * 16
    state = {"access": {"b" * 64: {"family": family, "expires": 2**40}}, "refresh": {}}
    legacy = tmp_path / "api_tokens.json"
    legacy.write_text(json.dumps(state))
    store = api_token_store.DurableTokenStore(hub)
    assert await store.start() == state
    assert not legacy.exists()
    pointer = json.loads((tmp_path / "api_tokens_store.json").read_text())
    encrypted = tmp_path / f"api_tokens_{pointer['generation']}.enc"
    assert "b" * 64 not in encrypted.read_text()

    api_token_recovery.write(str(tmp_path / "api_tokens_recovery.json"), "c" * 32, [family])
    restarted = api_token_store.DurableTokenStore(hub)
    assert await restarted.start() == {"access": {}, "refresh": {}}
    assert not (tmp_path / "api_tokens_recovery.json").exists()


@pytest.mark.asyncio
async def test_durable_vault_ambiguous_write_cannot_restore_revoked_family(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {
        "key_vault": {"enabled": True, "vault_url": "https://vault.example"}}}
    values = {}
    fail = False

    async def put(_hub, name, value, **_kwargs):
        values[name] = value
        if fail:
            raise RuntimeError("simulated uncertain write")

    async def get(_hub, name):
        return values.get(name)

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", get)
    family = "a" * 16
    state = {"access": {"b" * 64: {"family": family, "expires": 2**40}}, "refresh": {}}
    (tmp_path / "api_tokens.json").write_text(json.dumps(state))
    store = api_token_store.DurableTokenStore(hub)
    assert await store.start() == state
    initial = set(values)
    fail = True
    with pytest.raises(RuntimeError, match="uncertain write"):
        await store.commit({"access": {}, "refresh": {}}, [family], store.generation)
    assert not store.ready
    pending = set(values)
    fail = False
    restarted = api_token_store.DurableTokenStore(hub)
    assert await restarted.start() == {"access": {}, "refresh": {}}
    recovered = set(values) - pending
    assert len(recovered) == 1
    # A late completion of the uncertain write cannot change the active generation.
    orphan = next(iter(pending - initial))
    values[orphan] = api_token_store._encode(state)
    assert await api_token_store.DurableTokenStore(hub).start() == {"access": {}, "refresh": {}}
    assert not (tmp_path / "api_tokens.json").exists()
    assert not list(tmp_path.glob("api_tokens_*.enc"))


@pytest.mark.asyncio
async def test_durable_store_rejects_bad_pointer_and_backend_change(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    store = api_token_store.DurableTokenStore(hub)
    await store.start()
    hub.state.system_state["global_config"]["key_vault"] = {
        "enabled": True, "vault_url": "https://vault.example"}
    with pytest.raises(RuntimeError, match="backend changed"):
        await api_token_store.DurableTokenStore(hub).start()
    (tmp_path / "api_tokens_store.json").write_text("{}")
    hub.state.system_state["global_config"] = {}
    with pytest.raises(RuntimeError, match="pointer invalid"):
        await api_token_store.DurableTokenStore(hub).start()


@pytest.mark.asyncio
async def test_durable_store_all_family_recovery_fails_closed(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    state = {"access": {"a" * 64: {"family": "b" * 16, "expires": 2**40}},
             "refresh": {"c" * 64: {"family": "d" * 16, "expires": 2**40}}}
    (tmp_path / "api_tokens.json").write_text(json.dumps(state))
    store = api_token_store.DurableTokenStore(hub)
    await store.start()
    api_token_recovery.write(str(tmp_path / "api_tokens_recovery.json"), "e" * 32, ["*"])
    assert await api_token_store.DurableTokenStore(hub).start() == {"access": {}, "refresh": {}}


@pytest.mark.asyncio
async def test_durable_store_rejects_stale_concurrent_snapshot(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    store = api_token_store.DurableTokenStore(hub)
    state = await store.start()
    original_generation = store.generation
    await store.commit(state, [], original_generation)
    with pytest.raises(RuntimeError, match="changed concurrently"):
        await store.commit(state, [], original_generation)
    assert store.ready
    assert len(list(tmp_path.glob("api_tokens_*.enc"))) == 1


@pytest.mark.asyncio
async def test_durable_token_lifecycle_survives_restart_and_replay(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, refresh, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    assert api_tokens.bearer_session(_req(access))
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    api_tokens.load(hub)
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access))
    new_access, _, _ = await api_tokens.refresh_durable(hub, refresh)
    assert api_tokens.bearer_session(_req(access)) is None
    assert api_tokens.bearer_session(_req(new_access))
    assert await api_tokens.refresh_durable(hub, refresh) is None
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(new_access)) is None


@pytest.mark.asyncio
async def test_llm_and_regular_tokens_use_separate_durable_stores(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {
        "key_vault": {"enabled": True, "vault_url": "https://vault.example"}}}
    vault = {}

    async def put(_hub, name, value, **_kwargs):
        vault[name] = value

    async def get(_hub, name):
        return vault.get(name)

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", get)
    await api_tokens.start_durable(hub)
    initial_writes = len(vault)
    access, refresh, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    access, _, _ = await api_tokens.refresh_durable(hub, refresh)
    assert len(vault) == initial_writes
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    assert len(vault) == initial_writes + 1
    pointer = json.loads((tmp_path / "llm_api_tokens_store.json").read_text())
    cloud_state = api_token_store._decode(vault["lm-llm-api-tokens-" + pointer["generation"]])
    assert set(cloud_state["access"]) == {api_tokens._hash(key)}
    assert cloud_state["refresh"] == {}
    normal_pointer = json.loads((tmp_path / "api_tokens_store.json").read_text())
    local_state = api_token_store.read_local(
        str(tmp_path / f"api_tokens_{normal_pointer['generation']}.enc"))
    assert api_tokens._hash(access) in local_state["access"]
    assert api_tokens._hash(key) not in local_state["access"]
    assert not (tmp_path / "api_tokens.json").exists()
    api_tokens._access.clear()
    api_tokens._refresh.clear()
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access))
    assert api_tokens.bearer_session(_llm_req(key))


@pytest.mark.asyncio
async def test_llm_reset_rebinds_vault_without_reviving_old_keys(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    vault = {}

    async def put(_hub, name, value, **_kwargs):
        vault[name] = value

    async def get(_hub, name):
        return vault.get(name)

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", get)
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    old_key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    hub.state.system_state["global_config"]["key_vault"] = {
        "enabled": True, "vault_url": "https://vault.example"}
    assert api_tokens.bearer_session(_llm_req(old_key)) is None
    with pytest.raises(RuntimeError, match="backend changed"):
        await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access))
    await api_tokens.reset_llm_keys(hub, lambda: None)
    assert api_tokens.bearer_session(_req(access))
    new_key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    assert api_tokens.bearer_session(_llm_req(new_key))
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_llm_req(new_key))
    assert api_tokens.bearer_session(_llm_req(old_key)) is None
    hub.state.system_state["global_config"]["key_vault"]["enabled"] = False
    await api_tokens.reset_llm_keys(hub, lambda: None)
    assert api_tokens.bearer_session(_req(access))
    assert api_tokens.bearer_session(_llm_req(new_key)) is None
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_llm_req(old_key)) is None
    assert api_tokens.bearer_session(_llm_req(new_key)) is None


@pytest.mark.asyncio
async def test_interrupted_llm_reset_does_not_restore_old_key(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    old_key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    remove = api_token_store.DurableTokenStore._remove_pointer

    def fail_remove(_store):
        raise OSError("simulated reset interruption")

    monkeypatch.setattr(api_token_store.DurableTokenStore, "_remove_pointer", fail_remove)
    with pytest.raises(OSError, match="interruption"):
        await api_tokens.reset_llm_keys(hub, lambda: None)
    assert api_tokens.bearer_session(_llm_req(old_key)) is None
    monkeypatch.setattr(api_token_store.DurableTokenStore, "_remove_pointer", remove)
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_llm_req(old_key)) is None


@pytest.mark.asyncio
async def test_unavailable_llm_vault_keeps_regular_tokens_available(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, refresh, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    llm = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    llm_family = next(item["id"] for item in api_tokens.list_tokens("alice")
                      if item.get("scope") == "llm")
    api_tokens._durable_store.ready = False
    with pytest.raises(RuntimeError, match="unavailable"):
        await api_tokens.revoke_durable(hub, "alice", llm_family)
    api_tokens._durable_store.ready = True

    def unavailable(_hub):
        raise RuntimeError("vault unavailable")

    monkeypatch.setattr(api_token_store, "backend", unavailable)
    with pytest.raises(RuntimeError, match="vault unavailable"):
        await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access))
    replacement, _, _ = await api_tokens.refresh_durable(hub, refresh)
    assert api_tokens.bearer_session(_req(replacement))
    family = next(item["id"] for item in api_tokens.list_tokens("alice")
                  if item.get("scope") != "llm")
    assert await api_tokens.revoke_durable(hub, "alice", family)
    assert api_tokens.bearer_session(_req(replacement)) is None
    with pytest.raises(RuntimeError, match="unavailable"):
        await api_tokens.revoke_durable(hub, "alice", llm_family)
    with pytest.raises(RuntimeError, match="unavailable"):
        async with api_tokens.principal_change(hub, ["alice"]):
            pytest.fail("identity changed while LLM revocation could not be checked")
    monkeypatch.undo()
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(replacement)) is None
    assert api_tokens.bearer_session(_llm_req(llm))


@pytest.mark.asyncio
async def test_durable_token_mutation_failure_denies_bearer(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    family = api_tokens.list_tokens("alice")[0]["id"]

    def fail_write(_path, _data):
        raise OSError("simulated disk failure")

    monkeypatch.setattr(api_token_store, "write_local", fail_write)
    with pytest.raises(OSError, match="disk failure"):
        await api_tokens.revoke_durable(hub, "alice", family)
    assert api_tokens.bearer_session(_llm_req(access)) is None
    monkeypatch.undo()
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_llm_req(access)) is None


@pytest.mark.asyncio
async def test_cancelled_vault_write_finishes_before_recovery(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {
        "key_vault": {"enabled": True, "vault_url": "https://vault.example"}}}
    values = {}
    entered, finish = asyncio.Event(), asyncio.Event()
    pause = False

    async def put(_hub, name, value, **_kwargs):
        if pause:
            entered.set()
            await finish.wait()
        values[name] = value

    async def get(_hub, name):
        return values.get(name)

    monkeypatch.setattr(api_token_store.cloud_vault, "set_secret", put)
    monkeypatch.setattr(api_token_store.cloud_vault, "get_secret", get)
    store = api_token_store.DurableTokenStore(hub)
    state = await store.start()
    pause = True
    commit = asyncio.create_task(store.commit(state, [], store.generation))
    await entered.wait()
    commit.cancel()
    await asyncio.sleep(0)
    assert not commit.done()
    finish.set()
    with pytest.raises(asyncio.CancelledError):
        await commit
    assert not store.ready
    assert await store.start() == state


@pytest.mark.asyncio
async def test_long_lived_llm_key_is_tenant_and_route_scoped(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")

    def request(path):
        return types.SimpleNamespace(headers={"Authorization": f"Bearer {key}"},
                                     url=types.SimpleNamespace(path=path))

    assert api_tokens.bearer_session(request("/api/llm/openai/lab-a/v1/models"))
    assert api_tokens.bearer_session(request("/api/llm/openai/LAB-A/v1/chat/completions"))
    assert api_tokens.bearer_session(request("/api/llm/openai/lab-b/v1/models")) is None
    assert api_tokens.bearer_session(request("/auth/me")) is None
    metadata = api_tokens.list_tokens("alice")
    assert len(metadata) == 1 and metadata[0]["tenant"] == "lab-a"
    assert metadata[0]["expires"] is None
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(request("/api/llm/openai/lab-a/v1/models"))
    assert await api_tokens.revoke_durable(hub, "alice", metadata[0]["id"])
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(request("/api/llm/openai/lab-a/v1/models")) is None


@pytest.mark.asyncio
async def test_llm_key_rejects_case_colliding_tenant(tmp_path):
    from access import match_tenant_id

    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    hub.state.tenant_key = lambda tenant: match_tenant_id(tenant, {"lab-a", "LAB-A"})
    await api_tokens.start_durable(hub)
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    req = types.SimpleNamespace(headers={"Authorization": f"Bearer {key}"},
                                url=types.SimpleNamespace(path="/api/llm/openai/LAB-A/v1/models"))
    assert api_tokens.bearer_session(req) is None


@pytest.mark.asyncio
async def test_deleted_tenant_revokes_admin_keys_before_id_reuse(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("admin"), "lab-a")
    req = types.SimpleNamespace(headers={"Authorization": f"Bearer {key}"},
                                url=types.SimpleNamespace(path="/api/llm/openai/lab-a/v1/models"))
    assert api_tokens.bearer_session(req)
    assert await api_tokens.invalidate_llm_tenant_durable(hub, "lab-a") == 1
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(req) is None


@pytest.mark.asyncio
async def test_concurrent_durable_issuance_preserves_both_families(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    first, second = await asyncio.gather(
        api_tokens.issue_pair_durable(hub, _authorize("alice"), "one"),
        api_tokens.issue_pair_durable(hub, _authorize("alice"), "two"),
    )
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(first[0]))
    assert api_tokens.bearer_session(_req(second[0]))


@pytest.mark.asyncio
async def test_durable_user_batch_revocation_and_family_cap(tmp_path, monkeypatch):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    monkeypatch.setattr(api_tokens, "MAX_TOKENS_PER_USER", 1)
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    llm_request = types.SimpleNamespace(headers={"Authorization": f"Bearer {key}"},
                                       url=types.SimpleNamespace(path="/api/llm/openai/lab-a/v1/models"))
    assert api_tokens.bearer_session(llm_request)
    bob, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("bob"))
    assert await api_tokens.invalidate_users_durable(hub, ["alice", "bob"]) == 3
    await api_tokens.start_durable(hub)
    assert api_tokens.bearer_session(_req(access)) is None
    assert api_tokens.bearer_session(_req(bob)) is None
    assert api_tokens.bearer_session(llm_request) is None


@pytest.mark.asyncio
async def test_identity_change_blocks_concurrent_token_issuance(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    allowed = True

    def authorize():
        if not allowed:
            raise PermissionError("principal changed")
        return "alice", {"user_id": "alice"}

    async with api_tokens.principal_change(hub, ["alice"]):
        assert api_tokens.bearer_session(_llm_req(key)) is None
        assert api_tokens.bearer_session(_req(access)) is None
        pending = asyncio.create_task(api_tokens.issue_pair_durable(hub, authorize))
        await asyncio.sleep(0)
        assert not pending.done()
        allowed = False
    with pytest.raises(PermissionError, match="principal changed"):
        await pending


@pytest.mark.asyncio
async def test_identity_change_reauthorizes_before_revoking(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))

    def deny():
        raise PermissionError("administrator session expired")

    with pytest.raises(PermissionError, match="session expired"):
        async with api_tokens.principal_change(hub, ["alice"], authorize=deny):
            pytest.fail("unauthorized principal change ran")
    assert api_tokens.bearer_session(_req(access))


@pytest.mark.asyncio
async def test_legacy_identity_changes_serialize_and_reauthorize(tmp_path):
    """A pending identity change cannot bypass authorization without durable tokens."""
    hub = _fresh(tmp_path)
    allowed = True

    def authorize():
        if not allowed:
            raise PermissionError("administrator session expired")

    async def pending_change():
        async with api_tokens.principal_change(hub, authorize=authorize):
            pytest.fail("unauthorized principal change ran")

    async with api_tokens.principal_change(hub):
        task = asyncio.create_task(pending_change())
        await asyncio.sleep(0)
        assert not task.done()
        allowed = False
    with pytest.raises(PermissionError, match="session expired"):
        await task


@pytest.mark.asyncio
async def test_durable_start_waits_for_legacy_identity_change(tmp_path):
    """Starting token storage cannot replace a lock protecting an in-flight change."""
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    async with api_tokens.principal_change(hub):
        lock = api_tokens._identity_lock
        start = asyncio.create_task(api_tokens.start_durable(hub))
        await asyncio.sleep(0)
        assert api_tokens._identity_lock is lock
        assert not start.done()
    await start


def test_legacy_identity_lock_rejects_concurrent_event_loops(tmp_path):
    """Simultaneous first use cannot create independent identity locks."""
    hub = _fresh(tmp_path)
    barrier = threading.Barrier(2)
    release = threading.Event()
    rejected = threading.Event()
    outcomes = []

    def worker():
        async def change():
            barrier.wait(timeout=5)
            try:
                async with api_tokens.principal_change(hub):
                    outcomes.append("acquired")
                    assert release.wait(5)
            except RuntimeError as exc:
                outcomes.append(str(exc))
                rejected.set()

        asyncio.run(change())

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    try:
        assert rejected.wait(5)
    finally:
        release.set()
        for thread in threads:
            thread.join(5)
    assert sorted(outcomes) == ["Identity changes are active on another event loop", "acquired"]
    assert all(not thread.is_alive() for thread in threads)


@pytest.mark.asyncio
async def test_durable_token_issuance_rejects_foreign_event_loop(tmp_path):
    """Token operations must not bypass the identity lock's event-loop check."""
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    with pytest.raises(RuntimeError, match="another event loop"):
        await asyncio.to_thread(lambda: asyncio.run(
            api_tokens.issue_pair_durable(hub, _authorize("alice"))))


@pytest.mark.asyncio
@pytest.mark.parametrize("invalidate,args", [
    ("invalidate_user_durable", ("alice",)),
    ("invalidate_users_durable", (["alice"],)),
    ("invalidate_llm_tenant_durable", ("lab-a",)),
])
async def test_durable_invalidation_rejects_foreign_event_loop(tmp_path, invalidate, args):
    """Direct revocation helpers use the same event-loop boundary as issuance."""
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    with pytest.raises(RuntimeError, match="another event loop"):
        await asyncio.to_thread(lambda: asyncio.run(getattr(api_tokens, invalidate)(hub, *args)))


@pytest.mark.asyncio
async def test_durable_mode_rejects_legacy_plaintext_writes(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    with pytest.raises(RuntimeError, match="legacy API token persistence"):
        api_tokens.issue_pair(hub, "alice", {"user_id": "alice"})
    assert not (tmp_path / "api_tokens.json").exists()
    assert not api_tokens._durable_store.ready


@pytest.mark.asyncio
async def test_backend_change_disables_bearer_without_local_fallback(tmp_path):
    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    await api_tokens.start_durable(hub)
    access, _, _ = await api_tokens.issue_pair_durable(hub, _authorize("alice"))
    key = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "lab-a")
    assert api_tokens.bearer_session(_req(access))
    hub.state.system_state["global_config"]["key_vault"] = {
        "enabled": True, "vault_url": "https://vault.example"}
    assert api_tokens.bearer_session(_llm_req(key)) is None
    assert api_tokens.bearer_session(_req(access))
    assert not api_tokens._durable_store.ready


@pytest.mark.asyncio
async def test_llm_key_accepts_unique_friendly_tenant_name_and_fails_closed(tmp_path):
    """LLM keys resolve unique tenant display names and fail closed on ambiguity or Shared."""
    from access import match_tenant_id, openai_gateway_path, resolve_openai_tenant

    hub = _fresh(tmp_path)
    hub.state.system_state = {"global_config": {}}
    hub.state.tenant_state = {"tenants": {
        "t-alpha": {"name": "Alpha Lab"},
        "t-beta": {"name": "Beta"},
        "Beta": {"name": "Shadow Target"},
        "t-dup-1": {"name": "Shared Name"},
        "t-dup-2": {"name": "shared name"},
        "t-slash": {"name": "Org/Team"},
        "t-dots": {"name": ".."},
        "t-pct": {"name": "100% Lab"},
        "t-hash": {"name": "Lab #2"},
        "t-query": {"name": "R&D?"},
        "shared": {"name": "Shared", "shared": True},
    }}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    hub.state.tenant_key = lambda tenant: match_tenant_id(
        tenant, set(hub.state.tenant_state["tenants"]),
    )
    await api_tokens.start_durable(hub)

    # Issued by friendly name or canonical ID; both bind to the canonical tenant ID.
    key_alpha = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "alpha lab")
    key_t_beta = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "t-beta")
    key_beta_id = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "Beta")
    key_dup = await api_tokens.issue_llm_key_durable(hub, _authorize("alice"), "t-dup-1")

    def req(token, path):
        return types.SimpleNamespace(headers={"Authorization": f"Bearer {token}"},
                                     url=types.SimpleNamespace(path=path))

    # Friendly name (exact, case-insensitive, trimmed) and canonical ID both work.
    assert api_tokens.bearer_session(req(key_alpha, "/api/llm/openai/Alpha Lab/v1/models"))
    assert api_tokens.bearer_session(req(key_alpha, "/api/llm/openai/alpha lab/v1/chat/completions"))
    assert api_tokens.bearer_session(req(key_alpha, "/api/llm/openai/ Alpha Lab /v1/models"))
    assert api_tokens.bearer_session(req(key_alpha, "/api/llm/openai/t-alpha/v1/models"))
    assert api_tokens.bearer_session(req(key_alpha, "/api/llm/openai/t-beta/v1/models")) is None

    # Tenant ID takes precedence over another tenant's friendly name ("Beta" ID beats t-beta's name "Beta").
    assert api_tokens.bearer_session(req(key_beta_id, "/api/llm/openai/Beta/v1/models"))
    assert api_tokens.bearer_session(req(key_t_beta, "/api/llm/openai/Beta/v1/models")) is None
    assert api_tokens.bearer_session(req(key_t_beta, "/api/llm/openai/t-beta/v1/models"))

    # Duplicate friendly names fail closed; canonical ID still works.
    assert api_tokens.bearer_session(req(key_dup, "/api/llm/openai/Shared Name/v1/models")) is None
    assert api_tokens.bearer_session(req(key_dup, "/api/llm/openai/t-dup-1/v1/models"))

    # Shared tenant is rejected by both ID and friendly name.
    assert resolve_openai_tenant(hub.state, "shared") is None
    assert resolve_openai_tenant(hub.state, "Shared") is None

    # Friendly gateway path URL-encodes spaces and rejects unsafe or ambiguous/shadowed names.
    assert openai_gateway_path(hub.state, "t-alpha") == "/api/llm/openai/Alpha%20Lab/v1"
    assert openai_gateway_path(hub.state, "t-beta") is None
    assert openai_gateway_path(hub.state, "t-dup-1") is None
    assert openai_gateway_path(hub.state, "t-slash") is None
    assert openai_gateway_path(hub.state, "t-dots") is None
    assert openai_gateway_path(hub.state, "t-pct") is None
    assert openai_gateway_path(hub.state, "t-hash") is None
    assert openai_gateway_path(hub.state, "t-query") is None
    assert openai_gateway_path(hub.state, "shared") is None

    # Case-colliding tenant IDs fail closed without falling through to friendly names.
    hub.state.tenant_state["tenants"]["lab-x"] = {"name": "Lab-X"}
    hub.state.tenant_state["tenants"]["LAB-X"] = {"name": "Other"}
    assert resolve_openai_tenant(hub.state, "Lab-X") is None
