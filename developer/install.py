"""Install the limited local-only Developer bootstrap on a dedicated test host."""

import grp
import hashlib
import http.client
import json
import os
import platform
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
ROOT = Path("/opt/lm-developer")
UNIT = Path("/etc/systemd/system/lm-developer.service")
SOCKET = "/run/lm-developer/control.sock"
STATE = Path("/var/lib/lm-developer")
RUNTIME = Path("/run/lm-developer")
ACCOUNT = "lm-developer"
SERVICE = "lm-developer.service"
FILES = {"service.py": SOURCE / "service.py",
         "dev_environment_store.py": SOURCE.parent / "core/src/dev_environment_store.py"}
UNIT_SOURCE = SOURCE / SERVICE


def command(*args, check=True):
    """Run a local administrative command without a shell."""
    return subprocess.run(args, check=check, capture_output=True, text=True)


def check_host():
    """Reject unsupported hosts and missing source files before making changes."""
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise RuntimeError("The Developer bootstrap requires root on Linux")
    if sys.version_info < (3, 11):  # noqa: UP036 - this runs on arbitrary test hosts.
        raise RuntimeError("Python 3.11 or newer is required")
    for binary in ("systemctl", "git", "useradd"):
        if not shutil.which(binary):
            raise RuntimeError(f"Missing required command: {binary}")
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("A running systemd is required")
    command("systemctl", "show", "--property=Version", "--value")
    for source in (*FILES.values(), UNIT_SOURCE):
        if not source.is_file():
            raise RuntimeError(f"Missing required source file: {source}")


def prepare_root():
    """Use only a root-owned, non-writable installation directory."""
    ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise RuntimeError(f"Unsafe installation directory: {ROOT}")
    releases = ROOT / "releases"
    releases.mkdir(mode=0o755, exist_ok=True)
    info = releases.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise RuntimeError(f"Unsafe release directory: {releases}")


def service_identity(account_name=ACCOUNT, marker_name=".service-identity"):
    """Create a dedicated account or verify the identity recorded on first install."""
    marker = ROOT / marker_name
    try:
        account = pwd.getpwnam(account_name)
    except KeyError:
        if marker.exists() or marker.is_symlink():
            raise RuntimeError("Developer service account is missing; manual recovery required")
        command("useradd", "--system", "--user-group", "--no-create-home",
                "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", account_name)
        account = pwd.getpwnam(account_name)
        if account.pw_uid == 0 or account.pw_gid == 0:
            raise RuntimeError("Refusing a privileged Developer service account")
        fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(f"{account.pw_uid}:{account.pw_gid}\n")
            output.flush()
            os.fsync(output.fileno())
    else:
        try:
            info = marker.lstat()
            valid = (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                     and not info.st_mode & 0o077
                     and marker.read_text(encoding="ascii").strip()
                     == f"{account.pw_uid}:{account.pw_gid}")
        except FileNotFoundError:
            valid = False
        if not valid or account.pw_uid == 0 or account.pw_gid == 0:
            raise RuntimeError("Existing Developer account is not owned by this installation")
    try:
        group_id = grp.getgrnam(account_name).gr_gid
    except KeyError as error:
        raise RuntimeError("Developer service group is missing") from error
    if group_id != account.pw_gid:
        raise RuntimeError("Developer service account and group do not match")
    return account.pw_uid


def check_service_directories(uid):
    """Never let systemd take over an unrelated state or runtime directory."""
    for path in (STATE, RUNTIME):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise RuntimeError(f"Unsafe existing Developer directory: {path}")


def stage_release():
    """Stage exact source files under a content-addressed, root-owned release."""
    contents = {name: path.read_bytes() for name, path in FILES.items()}
    digest = hashlib.sha256()
    for name, data in sorted(contents.items()):
        digest.update(name.encode("ascii") + b"\0" + len(data).to_bytes(8, "big") + data)
    release = ROOT / "releases" / digest.hexdigest()
    if release.exists() or release.is_symlink():
        info = release.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or any(not _safe_release_file(release / name, data)
                       for name, data in contents.items())):
            raise RuntimeError(f"Existing release is invalid: {release}")
        return release
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=ROOT / "releases") as temporary:
        directory = Path(temporary)
        os.chmod(directory, 0o755)
        for name, data in contents.items():
            target = directory / name
            target.write_bytes(data)
            target.chmod(0o644)
        os.rename(directory, release)
    return release


def _safe_release_file(path, data):
    """Reject changed, writable, or non-regular release files."""
    try:
        info = path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022 and path.read_bytes() == data)
    except FileNotFoundError:
        return False


def current_target():
    """Read an existing managed release link without accepting arbitrary paths."""
    current = ROOT / "current"
    if not current.exists() and not current.is_symlink():
        return None
    if not current.is_symlink():
        raise RuntimeError("Developer current path is not a managed link")
    target = os.readlink(current)
    parts = Path(target).parts
    if (len(parts) != 2 or parts[0] != "releases" or len(parts[1]) != 64
            or any(c not in "0123456789abcdef" for c in parts[1])
            or not (ROOT / target).is_dir() or (ROOT / target).is_symlink()):
        raise RuntimeError("Developer current link does not name a managed release")
    return target


def switch_release(target):
    """Atomically switch the managed link, or remove it on first-install rollback."""
    current = ROOT / "current"
    if target is None:
        current.unlink(missing_ok=True)
        return
    temporary = ROOT / f".current-{os.getpid()}"
    os.symlink(target, temporary)
    try:
        os.replace(temporary, current)
    finally:
        temporary.unlink(missing_ok=True)


class UnixConnection(http.client.HTTPConnection):
    """Send an HTTP request over the private operator socket."""

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def verify_health():
    """Require the running service to disclose its real bootstrap capabilities."""
    expected = {"status": "ok", "stage": "bootstrap", "portal_available": False,
                "environment_provisioning_available": False, "feed_available": False}
    for attempt in range(20):
        connection = UnixConnection("localhost", timeout=1)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            body = response.read(8193)
            if response.status == 200 and len(body) <= 8192 and json.loads(body) == expected:
                return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            connection.close()
        if attempt != 19:
            time.sleep(0.5)
    raise RuntimeError("Developer bootstrap did not report the expected health and capabilities")


def install():
    """Install and verify a release, restoring the prior service on failure."""
    check_host()
    prepare_root()
    uid = service_identity()
    check_service_directories(uid)
    old_target = current_target()
    if UNIT.exists() or UNIT.is_symlink():
        info = UNIT.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or UNIT.read_bytes() != UNIT_SOURCE.read_bytes() or old_target is None):
            raise RuntimeError("Existing service unit is not a matching managed installation")
        new_unit = False
    else:
        if old_target is not None:
            raise RuntimeError("Managed release exists without its service unit")
        loaded = command("systemctl", "show", SERVICE, "--property=LoadState", "--value")
        if loaded.stdout.strip() != "not-found":
            raise RuntimeError("A different Developer service unit already exists")
        new_unit = True
    release = stage_release()
    active_result = command("systemctl", "is-active", "--quiet", SERVICE, check=False)
    enabled_result = command("systemctl", "is-enabled", "--quiet", SERVICE, check=False)
    if active_result.returncode not in (0, 3, 4) or enabled_result.returncode not in (0, 1, 4):
        raise RuntimeError("Unable to determine Developer service state")
    active = active_result.returncode == 0
    enabled = enabled_result.returncode == 0
    if new_unit and (active or enabled):
        raise RuntimeError("An unmanaged Developer service is already active or enabled")
    unit_created = False
    switched = False
    enable_attempted = False
    restart_attempted = False
    try:
        if new_unit:
            fd = os.open(UNIT, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            unit_created = True
            with os.fdopen(fd, "wb") as output:
                output.write(UNIT_SOURCE.read_bytes())
        switch_release(f"releases/{release.name}")
        switched = True
        command("systemctl", "daemon-reload")
        enable_attempted = True
        command("systemctl", "enable", SERVICE)
        restart_attempted = True
        command("systemctl", "restart", SERVICE)
        verify_health()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        failures = []
        def rollback(action):
            try:
                action()
            except (OSError, RuntimeError, subprocess.SubprocessError) as rollback_error:
                failures.append(str(rollback_error))
        if restart_attempted:
            rollback(lambda: command("systemctl", "stop", SERVICE))
        if switched:
            rollback(lambda: switch_release(old_target))
        if enable_attempted and not enabled:
            rollback(lambda: command("systemctl", "disable", SERVICE))
        if unit_created:
            rollback(UNIT.unlink)
            rollback(lambda: command("systemctl", "daemon-reload"))
        if restart_attempted and active and old_target:
            rollback(lambda: command("systemctl", "restart", SERVICE))
            rollback(verify_health)
        detail = f"; rollback failed: {', '.join(failures)}" if failures else ""
        raise RuntimeError(f"Developer installation failed: {error}{detail}") from error


def main():
    """Require explicit acknowledgement before installing a partial system."""
    print("Developer bootstrap: local operator API and loopback-only administrator setup.")
    print("Entra sign-in, branch/environment provisioning, and test feed are not available.")
    print("Use only a dedicated, isolated non-production Linux/systemd host.")
    bootstrap_installed = False
    try:
        if input("Type DEVELOPER to continue: ").strip() != "DEVELOPER":
            print("Aborted; nothing installed.")
            return 1
        if __package__:
            from . import install_portal
        else:
            import install_portal
        install_portal._contents()
        if not install_portal.UNIT_SOURCE.is_file() or not shutil.which("ss"):
            raise RuntimeError("Developer portal service files or ss are missing")
        install()
        bootstrap_installed = True
        install_portal.install()
    except (EOFError, ImportError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Developer bootstrap installation failed: {error}", file=sys.stderr)
        if bootstrap_installed:
            print("The local bootstrap remains installed; portal setup was not confirmed.", file=sys.stderr)
        return 1
    print("Developer bootstrap and loopback setup installed. No environments are created.")
    print("Operator health: sudo curl --unix-socket /run/lm-developer/control.sock http://localhost/health")
    return 0


if __name__ == "__main__":
    sys.exit(main())
