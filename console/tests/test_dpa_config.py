"""DPA knob persistence/validation (dpa_config.DpaConfigStore)."""
import json
import os
import stat

import dpa_config as dc
import dpa_scoped
import dpa_ssh
import pytest


def test_defaults_off_ssh_preferred(tmp_path):
    cfg = dc.DpaConfigStore(tmp_path / "dpa.json").effective()
    assert cfg["enabled"] is False
    assert cfg["ssh_enabled"] is True and cfg["telnet_enabled"] is False
    assert cfg["ssh_base"] == 3001 and cfg["telnet_bind"] == "127.0.0.1"


def test_legacy_role_config_still_means_telnet_on(tmp_path):
    cfg = dc.DpaConfigStore(tmp_path / "dpa.json", {
        "console_dpa_enabled": True, "console_dpa_bind": "10.0.0.5",
        "console_dpa_allow": "10.0.0.0/24"}).effective()
    assert cfg["enabled"] and cfg["telnet_enabled"]
    assert cfg["telnet_bind"] == "10.0.0.5" and cfg["allow"] == ["10.0.0.0/24"]


def test_update_persists_and_survives_restart_over_role_config(tmp_path):
    path = tmp_path / "dpa.json"
    st = dc.DpaConfigStore(path, {"console_dpa_enabled": False})
    ok, err = st.update({"enabled": True, "advertise_host": "con01.lab", "allow": "10.1.0.0/16",
                         "password": "correct horse", "vault_credential": {"bucket": "site", "name": "dpa"}})
    assert ok, err
    again = dc.DpaConfigStore(path, {"console_dpa_enabled": False}).effective()
    assert again["enabled"] is True  # persisted knob beats load-time role config
    assert again["advertise_host"] == "con01.lab" and again["allow"] == ["10.1.0.0/16"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_password_is_hashed_and_never_public(tmp_path):
    st = dc.DpaConfigStore(tmp_path / "dpa.json")
    assert st.update({"password": "correct horse",
                      "vault_credential": {"bucket": "site", "name": "dpa"}})[0]
    raw = json.loads((tmp_path / "dpa.json").read_text())
    assert "correct horse" not in json.dumps(raw)
    assert dpa_ssh.verify_password("correct horse", raw["password_hash"])
    assert not dpa_ssh.verify_password("wrong", raw["password_hash"])
    pub = st.public()
    assert pub["has_password"] is True and "password_hash" not in pub
    assert st.update({"clear_password": True})[0]
    assert st.public()["has_password"] is False


def test_validation_errors(tmp_path):
    st = dc.DpaConfigStore(tmp_path / "dpa.json")
    assert not st.update({"password": "short"})[0]
    assert not st.update({"allow": "10.0.0.0/8, bogus"})[0]
    assert not st.update({"ssh_base": 80})[0]
    assert not st.update({"ssh_bind": "not-an-ip"})[0]
    assert not st.update({"advertise_host": "bad host"})[0]
    assert not st.update({"authorized_keys": "garbage"})[0]
    # unauthenticated telnet off-localhost needs an allow-list
    assert not st.update({"telnet_enabled": True, "telnet_bind": "0.0.0.0"})[0]
    assert st.update({"telnet_enabled": True, "telnet_bind": "0.0.0.0", "allow": ["10.0.0.0/8"]})[0]
    # overlapping windows rejected
    assert not st.update({"ssh_base": 2250})[0]


def test_enable_requires_vault_password_and_disable_preserves_it(tmp_path):
    st = dc.DpaConfigStore(tmp_path / "dpa.json")
    assert not st.update({"enabled": True})[0]
    assert not st.update({"enabled": True, "password": "correct horse"})[0]
    ref = {"bucket": "site", "name": "dpa"}
    assert st.update({"enabled": True, "password": "correct horse", "vault_credential": ref})[0]
    assert not st.update({"clear_password": True})[0]
    assert not st.update({"vault_credential": {"bucket": "site", "name": "other"}})[0]
    assert st.public()["vault_credential"] == ref
    assert st.update({"enabled": False})[0]
    assert st.update({"enabled": True})[0]


def test_blank_bind_falls_back_to_default(tmp_path):
    st = dc.DpaConfigStore(tmp_path / "dpa.json")
    assert st.update({"ssh_bind": "", "telnet_bind": ""})[0]
    cfg = st.effective()
    assert cfg["ssh_bind"] == "0.0.0.0" and cfg["telnet_bind"] == "127.0.0.1"


def test_detect_advertise_host_returns_non_loopback_or_empty():
    ip = dc.detect_advertise_host("wss://127.0.0.1:443")
    assert not ip.startswith("127.")


def test_scoped_bindings_survive_restart_and_require_unique_tenant_passwords(tmp_path):
    """Tenant bindings are versioned, persisted without plaintext, and isolated."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    assert store.snapshot() is None
    revision = store.quarantine(None)
    ref_a = {"bucket": "tenant-a", "name": "dpa"}
    revision = store.bind(revision, "p1", "usb-a", "tenant-a", ref_a, "password-a")
    revision = store.quarantine(revision)
    revision = store.bind(revision, "p2", "usb-b", "tenant-a", ref_a, "password-a")
    revision = store.quarantine(revision)
    ref_b = {"bucket": "tenant-b", "name": "dpa"}
    with pytest.raises(dpa_scoped.ScopedDpaError, match="differ between tenants"):
        store.bind(revision, "p3", "usb-c", "tenant-b", ref_b, "password-a")
    revision = store.bind(revision, "p3", "usb-c", "tenant-b", ref_b, "password-b")
    state = dpa_scoped.ScopedDpaStore(path).snapshot()
    assert state["generation"] == revision and state["phase"] == "active"
    assert state["bindings"]["p3"] == {"tenant": "tenant-b", "hardware": "usb-c"}
    assert dpa_ssh.verify_password("password-b", state["credentials"]["tenant-b"]["password_hash"])
    assert "password-a" not in path.read_text() and "password-b" not in path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_scoped_shared_pool_credential_survives_without_bound_ports(tmp_path):
    """Keep the pool's separate password for a port returned by tenant deletion."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "__admin__", "name": "pool"},
                                      "pool-password")
    generation = store.bind(generation, "p1", "usb-a", "tenant-a",
                            {"bucket": "tenant-a", "name": "dpa"}, "tenant-password")
    generation = store.quarantine(generation)
    generation = store.unbind(generation, "p1")
    state = dpa_scoped.ScopedDpaStore(path).snapshot()
    assert state["pool_tenant"] == "shared"
    assert set(state["credentials"]) == {"shared"}
    generation = store.quarantine(generation)
    with pytest.raises(dpa_scoped.ScopedDpaError, match="differ between tenants"):
        store.bind(generation, "p2", "usb-b", "tenant-b",
                   {"bucket": "tenant-b", "name": "dpa"}, "pool-password")
    assert "pool-password" not in path.read_text()


def test_scoped_return_to_pool_is_durable_and_fences_other_mutations(tmp_path):
    """The return plan survives restart and cannot activate before it is completed."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "__admin__", "name": "pool"},
                                      "pool-password")
    generation = store.bind(generation, "p1", "hardware-a", "tenant-a",
                            {"bucket": "tenant-a", "name": "dpa"}, "tenant-password")
    generation = store.quarantine(generation)
    generation = store.bind(generation, "p2", "hardware-b", "tenant-b",
                            {"bucket": "tenant-b", "name": "dpa"}, "other-password")
    plan = {"p1": {"hardware": "hardware-a", "before": "", "after": "next-owner",
                   "owner": "tenant-a", "device_ip": ""}}
    with pytest.raises(dpa_scoped.ScopedDpaError, match="cover every tenant binding"):
        store.prepare_return(generation, "tenant-a", "operation-1", {})
    generation = store.prepare_return(generation, "tenant-a", "operation-1", plan)
    store = dpa_scoped.ScopedDpaStore(path)
    state = dpa_scoped.ScopedDpaStore(path).snapshot()
    assert state["generation"] == generation and state["phase"] == "quarantined"
    assert state["pending_return"]["ports"] == plan
    assert state["bindings"]["p1"]["tenant"] == "tenant-a"
    with pytest.raises(dpa_scoped.ScopedDpaError):
        store.activate_pool(generation)
    with pytest.raises(dpa_scoped.ScopedDpaError):
        store.finish_return(generation, "wrong-operation")
    generation = store.finish_return(generation, "operation-1")
    state = dpa_scoped.ScopedDpaStore(path).snapshot()
    assert state["phase"] == "active" and state["pending_return"] is None
    assert state["bindings"]["p1"] == {"tenant": "shared", "hardware": "hardware-a"}
    assert state["bindings"]["p2"]["tenant"] == "tenant-b"
    assert "tenant-a" not in state["credentials"]
    store = dpa_scoped.ScopedDpaStore(path)
    store.confirm_return("operation-1", "tenant-a", "shared", plan)
    with pytest.raises(dpa_scoped.ScopedDpaError, match="receipt"):
        store.confirm_return("operation-1", "tenant-a", "shared", {})
    with pytest.raises(dpa_scoped.ScopedDpaError, match="already completed"):
        store.prepare_return(generation, "tenant-a", "operation-1", plan)
    generation = store.quarantine(generation)
    assert store.snapshot()["completed_returns"]["operation-1"]["ports"] == plan
    generation = store.activate_pool(generation)
    with pytest.raises(dpa_scoped.ScopedDpaError, match="not previously used"):
        store.validate_binding("p1", "hardware-a", "tenant-c",
                               {"bucket": "tenant-c", "name": "dpa"}, "tenant-password")
    with pytest.raises(dpa_scoped.ScopedDpaError, match="distinct shared pool"):
        store.prepare_return(generation, "shared", "operation-2", {})


def test_scoped_return_accepts_a_pool_bound_subnet_port(tmp_path):
    """A subnet-visible port can already use the parent pool's DPA credential."""
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    ref = {"bucket": "__admin__", "name": "pool"}
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", ref, "pool-password")
    generation = store.quarantine(generation)
    generation = store.bind(generation, "p1", "hardware-a", "shared", ref, "pool-password")
    plan = {"p1": {"hardware": "hardware-a", "before": "old", "after": "new",
                   "owner": "shared", "device_ip": "192.0.2.1"}}
    generation = store.prepare_return(generation, "tenant-a", "operation-1", plan)
    store.finish_return(generation, "operation-1")
    assert store.snapshot()["bindings"]["p1"]["tenant"] == "shared"


def test_unscoped_return_journal_survives_restart_and_rejects_bad_receipts(tmp_path):
    """Keep the pending fence and exact operation after a process restart."""
    path = tmp_path / "returns.json"
    plan = {"p1": {"hardware": "hardware-a", "before": "old", "after": "new",
                   "owner": "tenant-a", "device_ip": ""}}
    journal = dpa_scoped.PortReturnJournal(path)
    journal.prepare("tenant-a", "shared", "operation-1", plan)
    journal = dpa_scoped.PortReturnJournal(path)
    assert journal.snapshot()["pending"]["ports"] == plan
    with pytest.raises(dpa_scoped.ScopedDpaError):
        journal.finish("wrong")
    journal.finish("operation-1")
    journal = dpa_scoped.PortReturnJournal(path)
    journal.confirm("operation-1", "tenant-a", "shared", plan)
    with pytest.raises(dpa_scoped.ScopedDpaError):
        journal.confirm("operation-1", "tenant-a", "shared", {})
    with pytest.raises(dpa_scoped.ScopedDpaError):
        journal.prepare("tenant-a", "shared", "operation-1", plan)


def test_scoped_pool_cannot_be_cleared_until_all_bindings_are_removed(tmp_path):
    """Pool removal never orphans an active tenant binding."""
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    generation = store.quarantine(None)
    generation = store.configure_pool(generation, "shared", {"bucket": "__admin__", "name": "pool"},
                                      "pool-password")
    generation = store.bind(generation, "p1", "hardware", "tenant",
                            {"bucket": "tenant", "name": "dpa"}, "tenant-password")
    generation = store.quarantine(generation)
    with pytest.raises(dpa_scoped.ScopedDpaError, match="Remove all"):
        store.clear_pool(generation)
    generation = store.unbind(generation, "p1")
    generation = store.quarantine(generation)
    generation = store.clear_pool(generation)
    state = store.snapshot()
    assert state["pool_tenant"] == "" and state["phase"] == "quarantined"
    with pytest.raises(dpa_scoped.ScopedDpaError, match="not previously used"):
        store.validate_binding("p1", "hardware", "tenant-b",
                               {"bucket": "tenant-b", "name": "dpa"}, "pool-password")
    assert store.clear_pool(generation) == generation + 1


def test_scoped_quarantine_and_generation_survive_restart(tmp_path):
    """A crash during a change cannot reactivate the previous binding."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    revision = store.quarantine(None)
    revision = store.bind(revision, "p1", "usb-a", "tenant-a",
                          {"bucket": "tenant-a", "name": "dpa"}, "password-a")
    with pytest.raises(dpa_scoped.ScopedDpaError, match="changed"):
        store.quarantine(revision - 1)
    revision = store.quarantine(revision)
    restarted = dpa_scoped.ScopedDpaStore(path)
    assert restarted.snapshot()["phase"] == "quarantined"
    with pytest.raises(dpa_scoped.ScopedDpaError, match="changed"):
        restarted.bind(revision - 1, "p1", "usb-a", "tenant-a",
                       {"bucket": "tenant-a", "name": "dpa"}, "password-a")
    revision = restarted.unbind(revision, "p1")
    assert restarted.snapshot()["generation"] == revision
    assert restarted.snapshot()["bindings"] == {} and restarted.snapshot()["credentials"] == {}


def test_scoped_password_history_blocks_legacy_rotated_and_unbound_reuse(tmp_path):
    """Previously known passwords cannot become another tenant's credential."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    a = {"bucket": "tenant-a", "name": "dpa"}
    b = {"bucket": "tenant-b", "name": "dpa"}
    revision = store.quarantine(None, dpa_ssh.hash_password("legacy-password"))
    with pytest.raises(dpa_scoped.ScopedDpaError, match="previously used"):
        store.bind(revision, "p1", "usb-a", "tenant-a", a, "legacy-password")
    revision = store.bind(revision, "p1", "usb-a", "tenant-a", a, "password-a")
    revision = store.quarantine(revision)
    revision = store.bind(revision, "p1", "usb-a", "tenant-a", a, "password-new")
    revision = store.quarantine(revision)
    revision = store.unbind(revision, "p1")
    store = dpa_scoped.ScopedDpaStore(path)
    revision = store.quarantine(revision)
    for password in ("legacy-password", "password-a", "password-new"):
        with pytest.raises(dpa_scoped.ScopedDpaError, match="previously used"):
            store.bind(revision, "p2", "usb-b", "tenant-b", b, password)
    assert store.bind(revision, "p2", "usb-b", "tenant-b", b, "password-b") > revision


def test_scoped_history_limit_never_blocks_unbinding(monkeypatch, tmp_path):
    """A full history blocks new passwords but not revocation."""
    monkeypatch.setattr(dpa_scoped, "_MAX_RETIRED_PASSWORDS", 1)
    store = dpa_scoped.ScopedDpaStore(tmp_path / "scoped.json")
    ref = {"bucket": "tenant-a", "name": "dpa"}
    revision = store.quarantine(None, dpa_ssh.hash_password("legacy-password"))
    with pytest.raises(dpa_scoped.ScopedDpaError, match="history is full"):
        store.bind(revision, "p1", "usb-a", "tenant-a", ref, "password-a")
    monkeypatch.setattr(dpa_scoped, "_MAX_RETIRED_PASSWORDS", 2)
    revision = store.bind(revision, "p1", "usb-a", "tenant-a", ref, "password-a")
    monkeypatch.setattr(dpa_scoped, "_MAX_RETIRED_PASSWORDS", 1)
    revision = store.quarantine(revision)
    revision = store.unbind(revision, "p1")
    assert store.snapshot()["bindings"] == {}
    assert len(store.snapshot()["retired"]) == 2


def test_scoped_write_failure_and_corruption_fail_closed(monkeypatch, tmp_path):
    """A failed activation never publishes credentials, and corruption is not ignored."""
    path = tmp_path / "scoped.json"
    store = dpa_scoped.ScopedDpaStore(path)
    revision = store.quarantine(None)

    def fail_replace(*args):
        raise OSError("disk unavailable")

    monkeypatch.setattr(dpa_scoped.os, "replace", fail_replace)
    with pytest.raises(OSError, match="disk unavailable"):
        store.bind(revision, "p1", "usb-a", "tenant-a",
                   {"bucket": "tenant-a", "name": "dpa"}, "password-a")
    assert store.snapshot()["phase"] == "quarantined"
    assert dpa_scoped.ScopedDpaStore(path).snapshot()["phase"] == "quarantined"
    path.write_text('{"version": 1}')
    with pytest.raises(dpa_scoped.ScopedDpaError, match="invalid"):
        dpa_scoped.ScopedDpaStore(path)


def test_scoped_hardware_requires_unique_stable_identity():
    """Unstable, duplicated, or missing hardware cannot acquire a binding."""
    port = {"port_id": "p1", "kind": "usb", "device": "/dev/ttyUSB0",
            "vid": "1234", "pid": "abcd", "serial": "", "location": "1-2"}
    identity, device = dpa_scoped.confirmed_hardware([port], "p1")
    assert identity and device == port["device"]
    assert dpa_scoped.confirmed_hardware([{**port, "location": ""}], "p1") is None
    assert dpa_scoped.confirmed_hardware([port, {**port, "port_id": "p2"}], "p1") is None
    assert dpa_scoped.confirmed_hardware([port, {**port, "location": "1-3"}], "p1") is None
    assert dpa_scoped.confirmed_hardware([port], "missing") is None


def test_scoped_open_hardware_checks_the_open_handle(tmp_path):
    """A serial handle must resolve to the bound USB identity, not just its tty name."""
    usb = tmp_path / "devices" / "usb1" / "1-2"
    tty = usb / "1-2:1.0" / "ttyUSB0"
    tty.mkdir(parents=True)
    (usb / "idVendor").write_text("1234")
    (usb / "idProduct").write_text("abcd")
    (usb / "serial").write_text("device-a")
    identity = json.dumps(["usb", "1234", "abcd", "device-a", "1-2"])
    with open("/dev/null", "rb") as handle:
        rdev = os.fstat(handle.fileno()).st_rdev
        char_dir = tmp_path / "dev" / "char" / f"{os.major(rdev)}:{os.minor(rdev)}"
        char_dir.mkdir(parents=True)
        (char_dir / "device").symlink_to(tty)
        assert dpa_scoped.confirmed_open_hardware(handle.fileno(), "/dev/null", identity, tmp_path)
        assert not dpa_scoped.confirmed_open_hardware(
            handle.fileno(), "/dev/null", json.dumps(["usb", "1234", "abcd", "other", "1-2"]), tmp_path)
        assert not dpa_scoped.confirmed_open_hardware(
            handle.fileno(), "/dev/zero", identity, tmp_path)
        (usb / "serial").unlink()
        assert not dpa_scoped.confirmed_open_hardware(handle.fileno(), "/dev/null", identity, tmp_path)
