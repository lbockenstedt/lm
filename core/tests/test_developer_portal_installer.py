"""Verify portal installation without changing the host."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from developer import install_portal as installer


@pytest.fixture
def install_context(tmp_path, monkeypatch):
    root = tmp_path / "install"
    unit = tmp_path / "unit"
    source = tmp_path / "source"
    source.mkdir()
    for name in installer.FILES:
        (source / name).write_text(name + " v1")
    unit_source = tmp_path / "unit-source"
    unit_source.write_text("test unit")
    monkeypatch.setattr(installer, "ROOT", root)
    monkeypatch.setattr(installer, "RELEASES", root / "portal-releases")
    monkeypatch.setattr(installer, "CURRENT", root / "portal-current")
    monkeypatch.setattr(installer, "UNIT", unit)
    monkeypatch.setattr(installer, "SOURCE", source)
    monkeypatch.setattr(installer, "UNIT_SOURCE", unit_source)
    monkeypatch.setattr(installer, "STATE", tmp_path / "state")
    monkeypatch.setattr(installer, "LOCK", tmp_path / "install.lock")
    monkeypatch.setattr(installer.bootstrap, "ROOT", root)
    monkeypatch.setattr(installer.bootstrap, "check_host", lambda: None)
    monkeypatch.setattr(installer.bootstrap, "service_identity", lambda *_: os.geteuid())
    monkeypatch.setattr(installer.shutil, "which", lambda _: "/usr/bin/ss")
    monkeypatch.setattr(installer, "_verify_health", lambda: None)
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
            state["enabled"] = False
        if action == "restart":
            state["active"] = True
        if action == "stop":
            state["active"] = False
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(installer.bootstrap, "command", command)
    return root, unit, source, state


def test_install_and_upgrade_keep_prior_release(install_context):
    root, unit, source, state = install_context
    installer.install()
    first = os.readlink(root / "portal-current")
    assert unit.is_file() and state["active"] and state["enabled"]
    assert (root / first / "developer/portal/setup_server.py").is_file()
    release = root / first
    environment = {**os.environ, "PYTHONPATH": str(release)}
    probe = subprocess.run(
        [sys.executable, "-c", "from developer import install_portal; install_portal._contents()"],
        cwd=release, env=environment, capture_output=True, text=True, check=False,
    )
    assert probe.returncode == 0, probe.stderr
    installer.install()
    assert os.readlink(root / "portal-current") == first
    (source / "portal.js").write_text("new script")
    installer.install()
    assert os.readlink(root / "portal-current") != first
    assert (root / first / "developer/portal/portal.js").read_text() == "portal.js v1"


def test_failed_first_install_removes_unit_and_link(install_context, monkeypatch):
    root, unit, _, state = install_context
    monkeypatch.setattr(installer, "_verify_health", lambda: (_ for _ in ()).throw(RuntimeError("unhealthy")))
    with pytest.raises(RuntimeError, match="unhealthy"):
        installer.install()
    assert not unit.exists() and not (root / "portal-current").exists()
    assert not state["active"] and not state["enabled"]


def test_failed_upgrade_restores_previous_release(install_context, monkeypatch):
    root, _, source, state = install_context
    installer.install()
    first = os.readlink(root / "portal-current")
    (source / "portal.js").write_text("new script")
    monkeypatch.setattr(installer, "_verify_health", lambda: (_ for _ in ()).throw(RuntimeError("unhealthy")))
    with pytest.raises(RuntimeError, match="unhealthy"):
        installer.install()
    assert os.readlink(root / "portal-current") == first
    assert state["active"] and state["enabled"]


def test_refuses_unmanaged_unit_and_tampered_release(install_context):
    root, unit, _, _ = install_context
    unit.write_text("unmanaged")
    with pytest.raises(RuntimeError, match="not a matching managed"):
        installer.install()
    unit.unlink()
    installer.install()
    (root / "portal-current/developer/portal/portal.js").write_text("tampered")
    with pytest.raises(RuntimeError, match="release is invalid"):
        installer.install()


def test_refuses_insecure_state_and_symlink_source(install_context):
    _, _, source, _ = install_context
    installer.STATE.mkdir(mode=0o755)
    with pytest.raises(RuntimeError, match="Unsafe existing portal state"):
        installer.install()
    installer.STATE.chmod(0o700)
    (source / "portal.js").unlink()
    (source / "portal.js").symlink_to(source / "portal.css")
    with pytest.raises(RuntimeError, match="Invalid portal source"):
        installer.install()


def test_health_requires_loopback_listener_owned_by_service(monkeypatch):
    payload = json.dumps({"setup_required": True, "azure_config_saved": False,
                          "entra_auth_available": False, "access_mode": "loopback-ssh-tunnel"}).encode()

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args):
            pass

        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda _: payload)

        def close(self):
            pass

    listener = ["LISTEN 0 5 127.0.0.1:8765 0.0.0.0:* users:((\"python3\",pid=42,fd=3))"]

    def command(*args, **kwargs):
        if args[0] == "ss":
            return SimpleNamespace(stdout="\n".join(listener), returncode=0)
        if "MainPID" in " ".join(args):
            return SimpleNamespace(stdout="42\n", returncode=0)
        return SimpleNamespace(stdout="", returncode=0)

    monkeypatch.setattr(installer.http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(installer.bootstrap, "command", command)
    monkeypatch.setattr(installer.time, "sleep", lambda _: None)
    installer._verify_health()
    listener[0] = listener[0].replace("pid=42", "pid=99")
    with pytest.raises(RuntimeError, match="loopback-only"):
        installer._verify_health()
    listener[0] = listener[0].replace("pid=99", "pid=42").replace("127.0.0.1:8765", "0.0.0.0:8765")
    with pytest.raises(RuntimeError, match="loopback-only"):
        installer._verify_health()
