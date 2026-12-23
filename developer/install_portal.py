"""Install the loopback-only first-login portal alongside the Developer bootstrap."""

import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if __package__:
    from . import install as bootstrap
else:
    import install as bootstrap

ROOT = Path("/opt/lm-developer")
RELEASES = ROOT / "portal-releases"
CURRENT = ROOT / "portal-current"
UNIT = Path("/etc/systemd/system/lm-dev-portal.service")
UNIT_SOURCE = Path(__file__).resolve().parent / "lm-dev-portal.service"
SOURCE = Path(__file__).resolve().parent / "portal"
STATE = Path("/var/lib/lm-dev-portal")
LOCK = Path("/run/lock/lm-dev-portal-installer.lock")
ACCOUNT = "lm-dev-portal"
SERVICE = "lm-dev-portal.service"
FILES = ("__init__.py", "setup_server.py", "bootstrap.py", "index.html", "portal.js", "portal.css")


def _safe_directory(path):
    """Require a root-owned directory not writable by other users."""
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise RuntimeError(f"Unsafe portal installation directory: {path}")


def _contents():
    """Read the portal and offline installer sources without following symlinks."""
    sources = {f"developer/portal/{name}": SOURCE / name for name in FILES}
    sources.update({
        "developer/install.py": Path(bootstrap.__file__),
        "developer/install_portal.py": Path(__file__),
        "developer/service.py": bootstrap.FILES["service.py"],
        "developer/lm-developer.service": bootstrap.UNIT_SOURCE,
        "developer/lm-dev-portal.service": UNIT_SOURCE,
        "core/src/dev_environment_store.py": bootstrap.FILES["dev_environment_store.py"],
    })
    result = {}
    for name, path in sources.items():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"Invalid portal source: {name}")
        result[name] = path.read_bytes()
    return result


def _stage_release(contents):
    """Stage an immutable, root-owned release with its own package namespace."""
    digest = hashlib.sha256()
    for name, data in sorted(contents.items()):
        digest.update(name.encode("ascii") + b"\0" + len(data).to_bytes(8, "big") + data)
    release = RELEASES / digest.hexdigest()
    if release.exists() or release.is_symlink():
        directories = {release}
        for name in contents:
            path = (release / name).parent
            while path != release:
                directories.add(path)
                path = path.parent
        for directory in directories:
            _safe_directory(directory)
        if any(not bootstrap._safe_release_file(release / name, data)
               for name, data in contents.items()):
            raise RuntimeError("Existing portal release is invalid")
        return release
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=RELEASES) as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        for name, data in contents.items():
            path = directory / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            parent = path.parent
            while parent != directory:
                parent.chmod(0o755)
                parent = parent.parent
            path.write_bytes(data)
            path.chmod(0o644)
        os.rename(directory, release)
    return release


def _current_target():
    """Accept only a relative link to a managed, root-owned portal release."""
    if not CURRENT.exists() and not CURRENT.is_symlink():
        return None
    if not CURRENT.is_symlink():
        raise RuntimeError("Portal current path is not a managed link")
    target = os.readlink(CURRENT)
    parts = Path(target).parts
    if (len(parts) != 2 or parts[0] != "portal-releases"
            or not re.fullmatch(r"[0-9a-f]{64}", parts[1])):
        raise RuntimeError("Portal current link does not name a managed release")
    _safe_directory(ROOT / target)
    return target


def _switch(target):
    """Atomically switch a managed portal release link."""
    if target is None:
        CURRENT.unlink(missing_ok=True)
        return
    temporary = ROOT / f".portal-current-{os.getpid()}"
    os.symlink(target, temporary)
    try:
        os.replace(temporary, CURRENT)
    finally:
        temporary.unlink(missing_ok=True)


def _verify_health():
    """Check capabilities and confirm the loopback listener belongs to this unit."""
    for attempt in range(20):
        connection = http.client.HTTPConnection("127.0.0.1", 8765, timeout=1)
        try:
            connection.request("GET", "/api/setup/status")
            response = connection.getresponse()
            body = response.read(8193)
            status = json.loads(body)
            active = bootstrap.command("systemctl", "is-active", "--quiet", SERVICE, check=False)
            pid = bootstrap.command("systemctl", "show", SERVICE, "--property=MainPID", "--value").stdout.strip()
            listeners = bootstrap.command("ss", "-H", "-lntp", "sport = :8765").stdout.splitlines()
            owned = (pid.isdecimal() and int(pid) > 0 and len(listeners) == 1
                     and len(listeners[0].split()) >= 4
                     and listeners[0].split()[3] == "127.0.0.1:8765"
                     and re.findall(r"\bpid=(\d+)\b", listeners[0]) == [pid])
            if (response.status == 200 and len(body) <= 8192 and isinstance(status, dict)
                    and type(status.get("setup_required")) is bool
                    and type(status.get("azure_config_saved")) is bool
                    and status.get("entra_auth_available") is False
                    and status.get("access_mode") == "loopback-ssh-tunnel"
                    and active.returncode == 0 and owned):
                return
        except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError):
            pass
        finally:
            connection.close()
        if attempt != 19:
            time.sleep(0.5)
    raise RuntimeError("Portal did not report healthy loopback-only setup from the managed service")


def _install_locked():
    """Install or upgrade the setup portal and restore the previous release on failure."""
    bootstrap.check_host()
    if not shutil.which("ss"):
        raise RuntimeError("Missing required command: ss")
    contents = _contents()
    if not UNIT_SOURCE.is_file():
        raise RuntimeError("Missing Developer portal service unit")
    bootstrap.prepare_root()
    _safe_directory(ROOT)
    RELEASES.mkdir(mode=0o755, exist_ok=True)
    _safe_directory(RELEASES)
    uid = bootstrap.service_identity(ACCOUNT, ".portal-service-identity")
    if STATE.exists() or STATE.is_symlink():
        info = STATE.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise RuntimeError("Unsafe existing portal state directory")
    old_target = _current_target()
    if UNIT.exists() or UNIT.is_symlink():
        info = UNIT.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or UNIT.read_bytes() != UNIT_SOURCE.read_bytes() or old_target is None):
            raise RuntimeError("Existing portal unit is not a matching managed installation")
        new_unit = False
    else:
        if old_target is not None:
            raise RuntimeError("Managed portal release exists without its service unit")
        loaded = bootstrap.command("systemctl", "show", SERVICE, "--property=LoadState", "--value")
        if loaded.stdout.strip() != "not-found":
            raise RuntimeError("A different portal service unit already exists")
        new_unit = True
    release = _stage_release(contents)
    active_result = bootstrap.command("systemctl", "is-active", "--quiet", SERVICE, check=False)
    enabled_result = bootstrap.command("systemctl", "is-enabled", "--quiet", SERVICE, check=False)
    if active_result.returncode not in (0, 3, 4) or enabled_result.returncode not in (0, 1, 4):
        raise RuntimeError("Unable to determine portal service state")
    active, enabled = active_result.returncode == 0, enabled_result.returncode == 0
    if new_unit and (active or enabled):
        raise RuntimeError("An unmanaged portal service is already active or enabled")
    unit_created = switched = enable_attempted = restart_attempted = False
    try:
        if new_unit:
            fd = os.open(UNIT, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            unit_created = True
            with os.fdopen(fd, "wb") as output:
                output.write(UNIT_SOURCE.read_bytes())
        _switch(f"portal-releases/{release.name}")
        switched = True
        bootstrap.command("systemctl", "daemon-reload")
        enable_attempted = True
        bootstrap.command("systemctl", "enable", SERVICE)
        restart_attempted = True
        bootstrap.command("systemctl", "restart", SERVICE)
        _verify_health()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        failures = []

        def rollback(action):
            try:
                action()
            except (OSError, RuntimeError, subprocess.SubprocessError) as rollback_error:
                failures.append(str(rollback_error))

        if restart_attempted:
            rollback(lambda: bootstrap.command("systemctl", "stop", SERVICE))
        if switched:
            rollback(lambda: _switch(old_target))
        if enable_attempted and not enabled:
            rollback(lambda: bootstrap.command("systemctl", "disable", SERVICE))
        if unit_created:
            rollback(UNIT.unlink)
            rollback(lambda: bootstrap.command("systemctl", "daemon-reload"))
        if restart_attempted and active and old_target:
            rollback(lambda: bootstrap.command("systemctl", "restart", SERVICE))
            rollback(_verify_health)
        detail = f"; rollback failed: {', '.join(failures)}" if failures else ""
        raise RuntimeError(f"Developer portal installation failed: {error}{detail}") from error


def install():
    """Serialize portal installation across concurrent root invocations."""
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RuntimeError("Unsafe portal installer lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        _install_locked()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def main():
    """Install the local setup UI without enabling Entra or environments."""
    try:
        install()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Developer portal installation failed: {error}", file=sys.stderr)
        return 1
    print("Developer portal setup installed on loopback; Entra and environments are not active.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
