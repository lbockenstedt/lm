"""Unit tests for the per-tenant + admin-slot credential vault (``cred_vault``).

The Key Vault broker is replaced by an in-memory dict so the crypto/metadata
logic is exercised without any Azure calls.

The tail of this file covers the SHARED-TENANT scoping of the route layer
(``routes/cred_vault.py``): a tenant flagged ``shared`` is fleet-visible, so
its bucket — and the shared-tenant passwords in it — must be reachable and
listed for every vault user, not only for users explicitly granted it.
"""
import ast
import asyncio
import copy
import os

import pytest

import cred_vault as cv
from _fakes import FakeHub, FakeState


@pytest.fixture()
def hub(monkeypatch):
    state = FakeState(system_state={"global_config": {"key_vault": {"vault_url": "https://vault.example/"}}})
    h = FakeHub(state=state)

    store: dict[str, str] = {}

    async def _set(hub, name, value, http=None):
        store[name] = value
        return f"id/{name}"

    async def _get(hub, name, http=None):
        return store.get(name)

    async def _del(hub, name, http=None):
        store.pop(name, None)
        return True

    monkeypatch.setattr(cv._cv, "active_provider", lambda _h: "azure")
    monkeypatch.setattr(cv._cv, "set_secret", _set)
    monkeypatch.setattr(cv._cv, "get_secret", _get)
    monkeypatch.setattr(cv._cv, "delete_secret", _del)
    h._kv_store = store
    return h


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def test_psk_set_and_verify(hub):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    assert cv.bucket_has_psk(hub, "t1")
    assert cv.verify_psk(hub, "t1", "hunter2pass")
    assert not cv.verify_psk(hub, "t1", "wrongpass")


def test_psk_too_short_rejected(hub):
    with pytest.raises(cv.CredVaultError):
        run(cv.set_bucket_psk(hub, "t1", "short"))


def test_put_requires_psk(hub):
    with pytest.raises(cv.CredVaultError):
        run(cv.put_secret(hub, "t1", "he", {"user": "a"}, psk="nope"))


@pytest.mark.parametrize("mode", ["hub", "psk"])
def test_description_edit_preserves_secret_and_all_credential_dates(hub, mode):
    """Metadata edits never replace encrypted values or move credential timestamps."""
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "login", {"username": "operator", "password": "test-only"},
                      mode=mode, psk="hunter2pass", description="Before"))
    before = copy.deepcopy(cv._meta(hub)["secrets"]["t1"]["login"])
    ciphertext = dict(hub._kv_store)
    result = run(cv.update_description(
        hub, "t1", "login", "After", psk="hunter2pass", actor="tenant-admin"))
    after = copy.deepcopy(cv._meta(hub)["secrets"]["t1"]["login"])
    assert result == {"bucket": "t1", "name": "login", "description": "After"}
    assert after.pop("description_updated_by") == "tenant-admin"
    assert after.pop("description_updated_at")
    after["description"] = "Before"
    assert after == before
    assert hub._kv_store == ciphertext


def test_description_edit_rejects_wrong_psk_and_missing_secret(hub):
    """Failures leave metadata unchanged and never create a secret."""
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "login", {"password": "test-only"}, psk="hunter2pass"))
    before = copy.deepcopy(cv._meta(hub))
    with pytest.raises(cv.CredVaultError):
        run(cv.update_description(hub, "t1", "login", "After", psk="wrong"))
    with pytest.raises(cv.CredVaultError):
        run(cv.update_description(hub, "t1", "missing", "After", psk="hunter2pass"))
    assert cv._meta(hub) == before


def test_automation_get_caches_cloud_reads_and_update_misses(hub):
    run(cv.set_bucket_psk(hub, cv.ADMIN_BUCKET, "adminpass1"))
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "k", {"v": "1"}, mode="hub",
                      psk="adminpass1", actor="admin"))
    reads = []
    real = cv._cv.get_secret

    async def counting(h, name, http=None):
        reads.append(name)
        return await real(h, name, http=http)
    cv._cv.get_secret = counting
    try:
        first = run(cv.automation_get(hub, cv.ADMIN_BUCKET, "k"))
        first["v"] = "mutated"
        assert run(cv.automation_get(hub, cv.ADMIN_BUCKET, "k")) == {"v": "1"}
        assert len(reads) == 1
        run(cv.put_secret(hub, cv.ADMIN_BUCKET, "k", {"v": "2"}, mode="hub",
                          psk="adminpass1", actor="admin"))
        assert run(cv.automation_get(hub, cv.ADMIN_BUCKET, "k")) == {"v": "2"}
    finally:
        cv._cv.get_secret = real


def test_psk_mode_roundtrip_and_wrong_psk(hub):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "he", {"username": "u", "password": "p"},
                      mode="psk", sec_type="login", psk="hunter2pass", actor="admin"))
    got = run(cv.reveal_secret(hub, "t1", "he", psk="hunter2pass"))
    assert got == {"username": "u", "password": "p"}
    # wrong PSK on reveal is rejected at the gate
    with pytest.raises(cv.CredVaultError):
        run(cv.reveal_secret(hub, "t1", "he", psk="wrongpass"))
    # psk-mode secrets are NOT unattended-readable
    with pytest.raises(cv.CredVaultError):
        run(cv.automation_get(hub, "t1", "he"))


def test_hub_mode_automation_readable(hub):
    run(cv.set_bucket_psk(hub, cv.ADMIN_BUCKET, "adminpass1"))
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "he-dns", {"username": "x", "password": "y"},
                      mode="hub", psk="adminpass1", actor="admin"))
    # tooling reads with no pass-phrase
    assert run(cv.automation_get(hub, cv.ADMIN_BUCKET, "he-dns")) == {"username": "x", "password": "y"}
    # interactive reveal still requires the PSK
    assert run(cv.reveal_secret(hub, cv.ADMIN_BUCKET, "he-dns", psk="adminpass1")) == {"username": "x", "password": "y"}
    with pytest.raises(cv.CredVaultError):
        run(cv.reveal_secret(hub, cv.ADMIN_BUCKET, "he-dns", psk="wrongpass"))


def test_dpa_enable_resolves_a_real_vault_secret(hub):
    """The DPA route resolves the vault entry without returning its password."""
    from test_console_dpa_cache_refresh import _DpaHub, _client

    run(cv.set_bucket_psk(hub, cv.ADMIN_BUCKET, "adminpass1"))
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "dpa-test", {"password": "dpa-test-password"},
                      mode="hub", psk="adminpass1"))
    spoke = _DpaHub()
    spoke.state = hub.state
    response = _client(spoke).post("/api/console/dpa", json={
        "spoke_id": "c1", "enabled": True,
        "vault_credential": {"bucket": cv.ADMIN_BUCKET, "name": "dpa-test"}})
    assert response.status_code == 200
    assert spoke.payloads[-1]["password"] == "dpa-test-password"
    assert "dpa-test-password" not in response.text
    assert "dpa-test-password" not in str(hub.state.system_state)
    assert "dpa-test-password" not in str(hub._kv_store)


def test_automation_list_by_type_multi_type(hub):
    """The console resolver now passes a tuple of types so ordinary ``login``
    secrets work as device-console logins alongside the dedicated ``console``
    type. Verify a multi-type scan returns both (automation-readable only)."""
    run(cv.set_bucket_psk(hub, cv.ADMIN_BUCKET, "adminpass1"))
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "dev-console",
                      {"username": "c", "password": "p1"},
                      mode="hub", sec_type="console", psk="adminpass1"))
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "switch-login",
                      {"username": "l", "password": "p2"},
                      mode="hub", sec_type="login", psk="adminpass1"))
    # A pass-phrase-only login must NOT be swept (hub can't read it unattended).
    run(cv.put_secret(hub, cv.ADMIN_BUCKET, "psk-login",
                      {"username": "z", "password": "p3"},
                      mode="psk", sec_type="login", psk="adminpass1"))
    names = {r["name"] for r in
             run(cv.automation_list_by_type(hub, ("console", "login"), [cv.ADMIN_BUCKET]))}
    assert names == {"dev-console", "switch-login"}
    # A single-type string still works (back-compat with other callers).
    only_console = {r["name"] for r in
                    run(cv.automation_list_by_type(hub, "console", [cv.ADMIN_BUCKET]))}
    assert only_console == {"dev-console"}


def test_ciphertext_never_plaintext_in_vault(hub):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "he", {"password": "s3cr3t-value"},
                      mode="psk", psk="hunter2pass"))
    assert all("s3cr3t-value" not in blob for blob in hub._kv_store.values())


def test_list_hides_values(hub):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "he", {"password": "s3cr3t-secret-value"},
                      mode="psk", sec_type="login", description="HE acct", psk="hunter2pass"))
    listed = cv.list_secrets(hub, "t1")
    assert listed[0]["name"] == "he"
    # field NAMES are non-secret metadata; the VALUE must never appear
    assert "s3cr3t-secret-value" not in str(listed)
    assert listed[0]["fields"] == ["password"]


def test_psk_rotation_rekeys_secrets(hub):
    run(cv.set_bucket_psk(hub, "t1", "oldpassword"))
    run(cv.put_secret(hub, "t1", "he", {"password": "keepme"}, mode="psk", psk="oldpassword"))
    run(cv.set_bucket_psk(hub, "t1", "newpassword", old_psk="oldpassword"))
    # old PSK no longer decrypts; new one does
    with pytest.raises(cv.CredVaultError):
        run(cv.reveal_secret(hub, "t1", "he", psk="oldpassword"))
    assert run(cv.reveal_secret(hub, "t1", "he", psk="newpassword")) == {"password": "keepme"}


def test_rotation_wrong_old_psk_rejected(hub):
    run(cv.set_bucket_psk(hub, "t1", "oldpassword"))
    with pytest.raises(cv.CredVaultError):
        run(cv.set_bucket_psk(hub, "t1", "newpassword", old_psk="bogus"))


def test_delete_removes_metadata_and_vault(hub):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    run(cv.put_secret(hub, "t1", "he", {"password": "x"}, mode="psk", psk="hunter2pass"))
    run(cv.delete_secret(hub, "t1", "he", psk="hunter2pass"))
    assert cv.list_secrets(hub, "t1") == []
    assert hub._kv_store == {}


def test_no_vault_falls_back_to_local_store(monkeypatch):
    """A vault-less hub (plain local VM) stores ciphertext in hub state and still
    roundtrips — the vault is used when available, never required."""
    state = FakeState(system_state={"global_config": {}})
    h = FakeHub(state=state)
    # No cloud vault provider enabled.
    assert cv._vault_available(h) is False

    run(cv.set_bucket_psk(h, "t1", "hunter2pass"))
    res = run(cv.put_secret(h, "t1", "he", {"username": "u", "password": "s3cr3t-value"},
                            mode="psk", sec_type="login", psk="hunter2pass", actor="admin"))
    assert res["store"] == "local"

    # ciphertext lives in hub state (local blobs), never as plaintext
    blobs = h.state.system_state["global_config"]["cred_vault"]["blobs"]
    assert blobs and all("s3cr3t-value" not in b for b in blobs.values())

    # roundtrips: reveal (PSK) + list marks it local + delete purges the blob
    assert run(cv.reveal_secret(h, "t1", "he", psk="hunter2pass")) == {"username": "u", "password": "s3cr3t-value"}
    assert cv.list_secrets(h, "t1")[0]["store"] == "local"
    run(cv.delete_secret(h, "t1", "he", psk="hunter2pass"))
    assert cv.list_secrets(h, "t1") == []
    assert h.state.system_state["global_config"]["cred_vault"]["blobs"] == {}


def test_no_vault_hub_mode_automation_readable(monkeypatch):
    """hub-mode secrets stored locally are still unattended-readable."""
    state = FakeState(system_state={"global_config": {}})
    h = FakeHub(state=state)
    run(cv.set_bucket_psk(h, cv.ADMIN_BUCKET, "adminpass1"))
    run(cv.put_secret(h, cv.ADMIN_BUCKET, "console-auto-credentials",
                      {"credentials": [{"username": "a", "password": "b"}]},
                      mode="hub", sec_type="console", psk="adminpass1"))
    got = run(cv.automation_get(h, cv.ADMIN_BUCKET, "console-auto-credentials"))
    assert got == {"credentials": [{"username": "a", "password": "b"}]}


# ── crypto-engine-failure handling (regression) ─────────────────────────────
# A runtime scrypt failure must NOT masquerade as a wrong pass-phrase. Before
# this guard, verify_psk swallowed every exception as False, so a transient
# crypto/resource error looked like "incorrect pass-phrase" for every bucket and
# tenant at once, with no trace in the logs.

def test_verify_psk_engine_failure_raises_not_false(hub, monkeypatch):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))

    def _boom(_pw, _salt):
        raise MemoryError("scrypt: cannot allocate")

    monkeypatch.setattr(cv, "_scrypt", _boom)
    with pytest.raises(cv.CredVaultEngineError):
        cv.verify_psk(hub, "t1", "hunter2pass")


def test_verify_psk_engine_failure_is_logged(hub, monkeypatch, caplog):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))

    def _boom(_pw, _salt):
        raise MemoryError("scrypt: cannot allocate")

    monkeypatch.setattr(cv, "_scrypt", _boom)
    with caplog.at_level("ERROR"):
        with pytest.raises(cv.CredVaultEngineError):
            cv.verify_psk(hub, "t1", "hunter2pass")
    assert any("ENGINE FAILURE" in r.getMessage() for r in caplog.records)


def test_require_psk_engine_failure_distinct_from_mismatch(hub, monkeypatch):
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))

    # A genuine mismatch stays a plain CredVaultError, not an engine error.
    with pytest.raises(cv.CredVaultError) as mismatch:
        cv._require_psk(hub, "t1", "wrongpass")
    assert not isinstance(mismatch.value, cv.CredVaultEngineError)
    assert "incorrect pass-phrase" in str(mismatch.value)

    # An engine failure surfaces as the distinct engine error, NOT a mismatch.
    def _boom(_pw, _salt):
        raise RuntimeError("openssl scrypt backend error")

    monkeypatch.setattr(cv, "_scrypt", _boom)
    with pytest.raises(cv.CredVaultEngineError) as engine:
        cv._require_psk(hub, "t1", "hunter2pass")
    assert "server crypto error" in str(engine.value)


def test_verify_psk_no_record_or_empty_still_false(hub):
    # Absent record / empty pass-phrase remain a plain False (not an engine error).
    assert cv.verify_psk(hub, "t1", "anything") is False
    run(cv.set_bucket_psk(hub, "t1", "hunter2pass"))
    assert cv.verify_psk(hub, "t1", "") is False


# ── shared-tenant scoping of the route layer (regression) ───────────────────
# A tenant flagged ``shared`` is fleet-visible (access.spoke_visible_to_session:
# "Shared tenant → visible to any user"), so its vault bucket — and the
# shared-tenant passwords stored in it — must be reachable/listed for EVERY
# vault user when they view their own named tenant. Before this fix the vault
# reach was an exact match against the session's grant list alone, so the
# shared tenant's bucket was invisible unless it happened to be granted.
#
# The route helpers are closures inside ``routes/cred_vault.py``'s ``register``,
# so (like the sibling reach-enforcement tests) we lift them with ``ast`` and
# exec them against in-memory fakes — no FastAPI app required.

_CV_ROUTES = os.path.join(os.path.dirname(__file__), "..", "src", "routes", "cred_vault.py")
_ROUTE_FUNCS = {"_all_tenants", "_reachable", "cv_buckets"}


def _lift(ns_extra):
    """Lift the vault route closures into ``ns_extra`` for direct testing."""
    import access
    ns = {"Request": object, "access": access}
    ns.update(ns_extra)
    for node in ast.walk(ast.parse(open(_CV_ROUTES).read())):
        if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in _ROUTE_FUNCS):
            node.decorator_list = []  # drop @app.get so we can exec bare
            exec(compile(ast.Module(body=[node], type_ignores=[]), _CV_ROUTES, "exec"), ns)
    return ns


class _RouteCV:
    """The vault-engine pieces the bucket-listing route touches."""
    ADMIN_BUCKET = cv.ADMIN_BUCKET

    def __init__(self, existing, psk_counts=None):
        self._existing = existing
        self._psk_counts = psk_counts or {}

    def list_buckets(self, hub):
        return self._existing

    def count_psk_secrets(self, hub, bucket):
        return self._psk_counts.get(bucket, 0)

    def _vault_available(self, hub):
        return True


def _route_ns(hub, cvr, sess, is_ga):
    return _lift({"hub": hub, "_cv": cvr,
                 "_sess": lambda request: sess,
                 "_is_global_admin": lambda s: is_ga,
                 "_acting_tenants": lambda s: (s.get("user", {}).get("tenants") or [])})


def test_shared_tenant_bucket_reachable_by_tenant_admin(monkeypatch):
    """The shared tenant's bucket is reachable by any vault user — its
    resources are fleet-visible, so its credentials must be too."""
    import access
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", "shared-lab", raising=False)
    ns = _route_ns(FakeHub(), _RouteCV([]), {"user": {"tenants": ["acme"]}}, False)
    reach = ns["_reachable"]
    sess = {"user": {"tenants": ["acme"]}}
    assert reach(sess, "shared-lab") is True      # shared infra bucket
    assert reach(sess, "acme") is True             # own tenant
    assert reach(sess, "globex") is False          # foreign tenant still refused
    assert reach(sess, cv.ADMIN_BUCKET) is False   # infra slot still refused


def test_reachable_without_shared_tenant_configured_unchanged(monkeypatch):
    """With no shared tenant configured, the exact-membership rule stands —
    no bucket becomes reachable by accident."""
    import access
    monkeypatch.setattr(access, "_SHARED_TENANT_ID", None, raising=False)
    ns = _route_ns(FakeHub(), _RouteCV([]), {"user": {"tenants": ["acme"]}}, False)
    reach = ns["_reachable"]
    sess = {"user": {"tenants": ["acme"]}}
    assert reach(sess, "acme") is True
    assert reach(sess, "shared-lab") is False      # not shared → foreign
    assert reach(sess, "globex") is False


def test_tenant_admin_bucket_list_includes_shared_tenant_bucket():
    """Viewing a named tenant lists the shared tenant's bucket alongside it:
    flagged ``is_shared``, never orphaned, with its friendly name — while
    foreign tenants and the admin slot stay hidden."""
    import access
    hub = FakeHub(state=FakeState(tenants={
        "acme": {"name": "Acme"},
        "shared-lab": {"name": "Shared Lab", "shared": True},
        "globex": {"name": "Globex"}}))
    access.refresh_shared_tenant(hub)  # conftest restores the cache after
    cvr = _RouteCV([{"bucket": "acme", "has_psk": True, "secret_count": 1},
                    {"bucket": "shared-lab", "has_psk": True, "secret_count": 2}])
    res = run(_route_ns(hub, cvr, {"user": {"tenants": ["acme"]}}, False)["cv_buckets"](object()))
    buckets = {b["bucket"]: b for b in res["buckets"]}
    # The shared bucket is visible WITHOUT being in the grant list.
    assert "shared-lab" in buckets
    assert buckets["shared-lab"]["is_shared"] is True
    assert buckets["shared-lab"]["name"] == "Shared Lab"
    # Live tenant buckets are never mislabelled orphaned (the label map used
    # to stay empty for non-admins, so their own bucket read as a dead end).
    assert buckets["acme"]["is_orphan"] is False
    assert buckets["shared-lab"]["is_orphan"] is False
    assert buckets["acme"]["is_shared"] is False
    # Foreign tenants and the admin slot stay hidden from a tenant-admin.
    assert "globex" not in buckets
    assert cv.ADMIN_BUCKET not in buckets


def test_bucket_list_without_shared_tenant_is_unchanged():
    """No shared tenant configured → the listing is exactly the grant list,
    with every row flagged ``is_shared: False``."""
    import access
    hub = FakeHub(state=FakeState(tenants={"acme": {"name": "Acme"},
                                           "globex": {"name": "Globex"}}))
    access.refresh_shared_tenant(hub)
    cvr = _RouteCV([{"bucket": "acme", "has_psk": True, "secret_count": 1}])
    res = run(_route_ns(hub, cvr, {"user": {"tenants": ["acme"]}}, False)["cv_buckets"](object()))
    buckets = {b["bucket"]: b for b in res["buckets"]}
    assert set(buckets) == {"acme"}
    assert all(b["is_shared"] is False for b in res["buckets"])
    assert buckets["acme"]["is_orphan"] is False
