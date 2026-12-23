"""Verify bootstrap installation and rollback without touching host services."""

import importlib.util
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("developer_install", REPO / "developer/install.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


@pytest.fixture
def install_context(tmp_path, monkeypatch):
    root = tmp_path / "install"
    unit = tmp_path / "unit"
    source = tmp_path / "source"
    source.mkdir()
    (source / "service.py").write_text("service v1")
    (source / "store.py").write_text("store v1")
    unit_source = source / "unit"
    unit_source.write_text("test unit")
    monkeypatch.setattr(installer, "ROOT", root)
    monkeypatch.setattr(installer, "UNIT", unit)
    monkeypatch.setattr(installer, "STATE", tmp_path / "state")
    monkeypatch.setattr(installer, "RUNTIME", tmp_path / "runtime")
    monkeypatch.setattr(installer, "UNIT_SOURCE", unit_source)
    monkeypatch.setattr(installer, "FILES", {
        "service.py": source / "service.py",
        "dev_environment_store.py": source / "store.py",
    })
    monkeypatch.setattr(installer, "check_host", lambda: None)
    monkeypatch.setattr(installer, "service_identity", os.geteuid)
    monkeypatch.setattr(installer, "verify_health", lambda: None)
    state = {"enabled": False, "active": False, "calls": []}

    def command(*args, check=True):
        state["calls"].append(args)
        action = args[1]
        if action == "show":
            return SimpleNamespace(returncode=0, stdout="not-found\n")
        if action == "is-active":
            return SimpleNamespace(returncode=0 if state["active"] else 3)
        if action == "is-enabled":
            return SimpleNamespace(returncode=0 if state["enabled"] else (1 if unit.exists() else 4))
        if action == "enable":
            state["enabled"] = True
        if action == "disable":
            assert unit.exists()
            state["enabled"] = False
        if action == "restart":
            state["active"] = True
        if action == "stop":
            state["active"] = False
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(installer, "command", command)
    return root, unit, source, state


def test_install_and_update_preserve_state_and_are_idempotent(install_context):
    root, unit, source, state = install_context
    installer.install()
    first = os.readlink(root / "current")
    assert unit.is_file() and state["active"] and state["enabled"]
    installer.install()
    assert os.readlink(root / "current") == first
    (source / "service.py").write_text("service v2")
    installer.install()
    assert os.readlink(root / "current") != first
    assert (root / first / "service.py").read_text() == "service v1"
    assert (root / "current" / "service.py").read_text() == "service v2"


def test_failed_update_restores_running_release(install_context, monkeypatch):
    root, _, source, state = install_context
    installer.install()
    first = os.readlink(root / "current")
    (source / "service.py").write_text("service v2")
    monkeypatch.setattr(installer, "verify_health", lambda: (_ for _ in ()).throw(RuntimeError("unhealthy")))
    with pytest.raises(RuntimeError, match="unhealthy"):
        installer.install()
    assert os.readlink(root / "current") == first
    assert state["active"] and state["enabled"]


def test_failed_first_install_removes_managed_unit_and_link(install_context, monkeypatch):
    root, unit, _, state = install_context
    monkeypatch.setattr(installer, "verify_health", lambda: (_ for _ in ()).throw(RuntimeError("unhealthy")))
    with pytest.raises(RuntimeError, match="unhealthy"):
        installer.install()
    assert not unit.exists() and not (root / "current").exists()
    assert not state["active"] and not state["enabled"]


def test_refuses_unmanaged_unit_and_release(install_context):
    root, unit, _, _ = install_context
    unit.write_text("unmanaged")
    with pytest.raises(RuntimeError, match="not a matching managed"):
        installer.install()
    unit.unlink()
    root.mkdir(exist_ok=True)
    (root / "current").symlink_to("/tmp")
    with pytest.raises(RuntimeError, match="managed release"):
        installer.install()


def test_refuses_changed_release_file(install_context):
    root, _, _, _ = install_context
    installer.install()
    (root / "current" / "service.py").write_text("tampered")
    with pytest.raises(RuntimeError, match="Existing release is invalid"):
        installer.install()


def test_refuses_preexisting_unmanaged_account(tmp_path, monkeypatch):
    monkeypatch.setattr(installer, "ROOT", tmp_path)
    monkeypatch.setattr(installer.pwd, "getpwnam",
                        lambda _: SimpleNamespace(pw_uid=999, pw_gid=999))
    with pytest.raises(RuntimeError, match="not owned by this installation"):
        installer.service_identity()


def test_refuses_insecure_existing_state_directory(install_context):
    installer.STATE.mkdir(mode=0o755)
    with pytest.raises(RuntimeError, match="Unsafe existing Developer directory"):
        installer.install()


def test_host_check_rejects_missing_prerequisite(monkeypatch):
    monkeypatch.setattr(installer.platform, "system", lambda: "Linux")
    monkeypatch.setattr(installer.os, "geteuid", lambda: 0)
    monkeypatch.setattr(installer.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="Missing required command"):
        installer.check_host()


def test_menu_dispatches_developer_install():
    menu = (REPO / "install_menu.sh").read_text()
    function = menu.split("top_menu() {", 1)[1].split("\n}\n", 1)[0]
    script = ("C_BOLD='' C_CYAN='' C_RESET='' C_RED=''\n"
              "top_menu() {" + function + "\n}\ntop_menu\nprintf 'MODE=%s' \"$MODE\"\n")
    result = subprocess.run(["bash", "-c", script], input="5\n", text=True,
                            capture_output=True, check=True)
    assert "MODE=developer" in result.stdout
    assert 'developer)  reexec_root python3 "$CLONE_ROOT/developer/install.py"' in menu
