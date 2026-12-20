"""Fleet OS-package updates: eligibility, parsing, and the safety guarantees."""
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import os_update  # noqa: E402


# ── eligibility: appliances must NEVER be apt-managed ────────────────────────
def test_truenas_is_refused_even_though_it_has_apt(monkeypatch):
    # TrueNAS SCALE is Debian underneath and DOES ship apt — an apt-first probe
    # would call it eligible and then break its own updater. Appliance markers
    # must be checked first.
    monkeypatch.setattr(os_update.os.path, "exists",
                        lambda p: p in ("/usr/bin/midclt",))
    monkeypatch.setattr(os_update.shutil, "which", lambda b: "/usr/bin/" + b)
    cap = os_update.detect_capability()
    assert cap["eligible"] is False and cap["flavor"] == "truenas"
    assert "appliance" in cap["reason"].lower()


def test_opnsense_is_refused(monkeypatch):
    monkeypatch.setattr(os_update.os.path, "exists",
                        lambda p: p == "/usr/local/sbin/opnsense-version")
    monkeypatch.setattr(os_update.shutil, "which", lambda b: None)
    assert os_update.detect_capability()["flavor"] == "opnsense"


def test_non_debian_host_is_refused(monkeypatch):
    monkeypatch.setattr(os_update.os.path, "exists", lambda p: False)
    monkeypatch.setattr(os_update.shutil, "which", lambda b: None)
    cap = os_update.detect_capability()
    assert cap["eligible"] is False and "apt-get" in cap["reason"]


def test_proxmox_and_plain_debian_are_eligible(monkeypatch):
    monkeypatch.setattr(os_update.os.path, "exists", lambda p: False)
    monkeypatch.setattr(os_update.shutil, "which", lambda b: "/usr/sbin/" + b)
    assert os_update.detect_capability() == {
        "eligible": True, "manager": "apt", "flavor": "proxmox", "reason": ""}
    monkeypatch.setattr(os_update.shutil, "which",
                        lambda b: None if b == "pveversion" else "/usr/bin/" + b)
    assert os_update.detect_capability()["flavor"] == "debian"


def test_apply_refuses_on_an_ineligible_node(monkeypatch):
    # The critical guarantee: apply must REFUSE, never improvise, on an appliance.
    monkeypatch.setattr(os_update, "detect_capability",
                        lambda: {"eligible": False, "manager": None,
                                 "flavor": "truenas", "reason": "appliance-managed"})
    called = []
    monkeypatch.setattr(os_update, "_run", lambda *a, **k: called.append(a))
    r = os_update.apply_updates()
    assert r["status"] == "ERROR" and r["eligible"] is False
    assert not called, "must not shell out on an ineligible node"


# ── parsing ──────────────────────────────────────────────────────────────────
def test_parses_and_flags_security():
    out = os_update._parse_upgradable(
        "Listing...\n"
        "libssl3/bookworm-security 3.0.14 amd64 [upgradable from: 3.0.13]\n"
        "pve-manager/stable 8.2.4 all [upgradable from: 8.2.2]\n")
    assert [p["package"] for p in out] == ["libssl3", "pve-manager"]
    assert out[0]["security"] is True and out[1]["security"] is False
    assert out[0]["current"] == "3.0.13" and out[0]["candidate"] == "3.0.14"


def test_malformed_lines_are_skipped_not_guessed():
    # A half-parsed package name in an approval UI is worse than a missing row.
    out = os_update._parse_upgradable(
        "Listing...\ngarbage\n\nnoslash 1.0\nok/stable 2.0 amd64 [upgradable from: 1.0]\n")
    assert [p["package"] for p in out] == ["ok"]


def test_empty_input():
    assert os_update._parse_upgradable("") == []
    assert os_update._parse_upgradable(None) == []


# ── no auto-reboot, ever ─────────────────────────────────────────────────────
def test_apply_never_invokes_reboot(monkeypatch):
    monkeypatch.setattr(os_update, "_is_root", lambda: True)
    monkeypatch.setattr(os_update.os, "listdir", lambda path: [])
    monkeypatch.setattr(os_update, "detect_capability",
                        lambda: {"eligible": True, "manager": "apt",
                                 "flavor": "proxmox", "reason": ""})
    monkeypatch.setattr(os_update, "check_updates",
                        lambda refresh=True: {"status": "SUCCESS", "eligible": True, "count": 3})
    seen = []

    class _R:
        returncode = 0
        stdout = "done"
        stderr = ""

    def _fake(argv, timeout):
        seen.append(argv)
        return _R()
    monkeypatch.setattr(os_update, "_run", _fake)
    monkeypatch.setattr(os_update, "_reboot_required", lambda: True)
    r = os_update.apply_updates()
    assert r["status"] == "SUCCESS"
    assert r["reboot_required"] is True, "must REPORT the need"
    flat = " ".join(" ".join(a) for a in seen)
    assert "reboot" not in flat and "shutdown" not in flat, \
        "must never reboot the node itself"
    assert "dist-upgrade" in flat


def test_apply_uses_noninteractive_options(monkeypatch):
    # Without these a changed conffile prompts on stdin and hangs mid-upgrade.
    assert os_update._APT_ENV["DEBIAN_FRONTEND"] == "noninteractive"
    assert "--force-confold" in " ".join(os_update._APT_CONF)


# ── selective patching, privilege, reboot ────────────────────────────────────
_ELIGIBLE = {"eligible": True, "manager": "apt", "flavor": "debian", "reason": ""}


class _OkRun:
    returncode = 0
    stdout = ""
    stderr = ""


def _recording_run(monkeypatch):
    seen = []

    def _fake(argv, timeout):
        seen.append(argv)
        return _OkRun()
    monkeypatch.setattr(os_update, "_run", _fake)
    return seen


@pytest.fixture
def root_node(monkeypatch):
    monkeypatch.setattr(os_update.os, "listdir", Mock(return_value=[]))
    monkeypatch.setattr(os_update, "_is_root", lambda: True)
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))
    monkeypatch.setattr(os_update, "_reboot_required", lambda: False)


def _pending(*names):
    return lambda refresh=True: {"status": "SUCCESS", "eligible": True, "count": len(names),
                                 "packages": [{"package": n} for n in names]}


def test_empty_package_list_is_refused_never_widened(root_node, monkeypatch):
    # The dangerous failure: [] silently becoming "upgrade everything".
    seen = _recording_run(monkeypatch)
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    r = os_update.apply_updates([])
    assert r["status"] == "ERROR" and "no packages" in r["message"]
    assert not seen


def test_invalid_package_names_are_refused(root_node, monkeypatch):
    seen = _recording_run(monkeypatch)
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    r = os_update.apply_updates(["-oAPT::Foo=1", "bash;reboot"])
    assert r["status"] == "ERROR" and "invalid package" in r["message"]
    assert not seen


def test_selected_packages_use_only_upgrade_and_skip_non_pending(root_node, monkeypatch):
    seen = _recording_run(monkeypatch)
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl", "curl"))
    r = os_update.apply_updates(["openssl", "vim"])
    assert r["status"] == "SUCCESS" and r["mode"] == "packages"
    assert r["packages_applied"] == ["openssl"] and r["skipped"] == ["vim"]
    argv = seen[-1]
    assert argv[:3] == ["apt-get", "install", "--only-upgrade"]
    assert argv[-1] == "openssl" and "curl" not in argv
    assert "dist-upgrade" not in argv


def test_nothing_still_pending_is_a_noop_success(root_node, monkeypatch):
    seen = _recording_run(monkeypatch)
    monkeypatch.setattr(os_update, "check_updates", _pending("curl"))
    r = os_update.apply_updates(["openssl"])
    assert r["status"] == "SUCCESS" and r["applied"] == 0 and r["skipped"] == ["openssl"]
    assert not seen


def test_non_root_goes_through_the_sudo_helper(monkeypatch):
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    assert os_update._privileged("upgrade-only", ["openssl"]) == [
        "sudo", "-n", os_update.HELPER, "upgrade-only", "openssl"]
    assert os_update._privileged("reboot")[:4] == ["sudo", "-n", os_update.HELPER, "reboot"]


def test_non_root_without_helper_is_blocked_with_a_reason(monkeypatch):
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    monkeypatch.setattr(os_update.os.path, "exists", lambda p: False)
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))
    seen = _recording_run(monkeypatch)
    r = os_update.apply_updates()
    assert r["status"] == "ERROR" and "lm-os-update" in r["message"]
    assert os_update.reboot_node()["status"] == "ERROR"
    assert not seen


def test_check_reports_features_and_blocker(monkeypatch):
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    monkeypatch.setattr(os_update.os.path, "exists", lambda p: False)
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))

    class _R:
        returncode = 0
        stdout = "ok/stable 2.0 amd64 [upgradable from: 1.0]\n"
        stderr = ""
    seen = []
    monkeypatch.setattr(os_update, "_run", lambda argv, t: (seen.append(argv), _R())[1])
    r = os_update.check_updates(refresh=True)
    assert r["features"] == ["packages", "reboot", "fix_access"]
    assert "lm-os-update" in r["apply_blocker"]
    # Blocked node: no privileged refresh attempted, just unprivileged reads.
    assert seen[0] == ["apt", "list", "--upgradable"]
    assert not any(a[0] == "sudo" for a in seen)
    assert r["count"] == 1


def test_reboot_is_delayed_and_refused_on_appliances(root_node, monkeypatch):
    seen = _recording_run(monkeypatch)
    r = os_update.reboot_node()
    assert r["status"] == "SUCCESS"
    assert seen[-1][:3] == ["shutdown", "-r", "+1"]
    monkeypatch.setattr(os_update, "detect_capability",
                        lambda: {"eligible": False, "reason": "appliance"})
    seen.clear()
    assert os_update.reboot_node()["status"] == "ERROR"
    assert not seen


def test_helper_script_rejects_bad_package_names_before_apt():
    import subprocess
    helper = Path(__file__).resolve().parents[2] / "scripts" / "lm-os-update"
    for bad in ("-oAPT::Foo=1", "a;reboot", "UPPER"):
        r = subprocess.run(["bash", str(helper), "upgrade-only", bad],
                           capture_output=True, text=True)
        assert r.returncode == 2 and "invalid package name" in r.stderr
    r = subprocess.run(["bash", str(helper), "rm"], capture_output=True, text=True)
    assert r.returncode == 2


def test_helper_only_runs_fixed_headless_dpkg_configuration(tmp_path):
    """The privileged recovery action accepts no arbitrary arguments."""
    import os
    helper = Path(__file__).resolve().parents[2] / "scripts" / "lm-os-update"
    dpkg = tmp_path / "dpkg"
    dpkg.write_text('#!/bin/sh\nprintf "%s\\n" "$DEBIAN_FRONTEND" "$LC_ALL" "$@"\n')
    dpkg.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "LM_OS_UPDATE_UNIT": "1"}
    result = subprocess.run(["bash", str(helper), "configure"], env=env,
                            capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["noninteractive", "C", "--force-confdef", "--force-confold",
                                          "--configure", "-a"]
    assert subprocess.run(["bash", str(helper), "configure", "--force-all"],
                          capture_output=True, text=True, check=False).returncode == 2
    probe = subprocess.run(["bash", str(helper), "supports-configure"],
                           capture_output=True, text=True, check=False)
    assert probe.returncode == 0 and probe.stdout.strip() == "dpkg-configure-v1"


# ── fix_access: one-time root/sudo login installs the helper ─────────────────

_FAKE_SU = r'''
import getpass, sys
pw = getpass.getpass("Password: ")
sys.exit(0 if pw == "s3cret" else 1)
'''


def test_password_is_typed_at_the_prompt_over_a_pty(tmp_path):
    script = tmp_path / "fake_su.py"
    script.write_text(_FAKE_SU)
    rc, out = os_update._run_with_password([sys.executable, str(script)], "s3cret", 1, 20)
    assert rc == 0
    assert "s3cret" not in out
    rc, _ = os_update._run_with_password([sys.executable, str(script)], "wrong", 1, 20)
    assert rc == 1


def test_a_second_prompt_beyond_the_limit_is_a_failure_not_a_hang(tmp_path):
    script = tmp_path / "reprompt.py"
    script.write_text("import getpass\nwhile True: getpass.getpass('Password: ')\n")
    rc, _ = os_update._run_with_password([sys.executable, str(script)], "x", 1, 20)
    assert rc == -1


def test_install_script_embeds_helper_and_validates_sudoers():
    s = os_update._install_script(b"#!/bin/bash\necho hi\n", "svc_lm")
    assert "base64 -d > /usr/local/bin/lm-os-update.new" in s
    assert "svc_lm ALL=(ALL) NOPASSWD: /usr/local/bin/lm-os-update *" in s
    assert s.index("visudo -cf") < s.index("mv -f /etc/sudoers.d/lm-os-update.new")
    # Helper last: a failed sudoers step must leave the node still "blocked".
    assert s.index("mv -f /etc/sudoers.d/lm-os-update.new") < s.index("mv -f /usr/local/bin/lm-os-update.new")


def _blocked(monkeypatch):
    state = {"blocked": True}
    monkeypatch.setattr(os_update, "_privilege_blocker",
                        lambda: "blocked" if state["blocked"] else "")
    monkeypatch.setattr(os_update, "_supports_dpkg_configure", lambda: not state["blocked"])
    return state


def test_fix_access_is_a_noop_when_not_blocked(monkeypatch):
    monkeypatch.setattr(os_update, "_privilege_blocker", lambda: "")
    monkeypatch.setattr(os_update, "_supports_dpkg_configure", lambda: True)
    assert os_update.fix_access("root", "pw")["status"] == "SUCCESS"


def test_fix_access_root_uses_su_and_one_prompt(monkeypatch):
    state = _blocked(monkeypatch)
    calls = []

    def _fake(argv, password, max_prompts, timeout):
        calls.append((argv, password, max_prompts))
        state["blocked"] = False
        return 0, ""

    class _R:
        returncode = 0
    monkeypatch.setattr(os_update, "_run_with_password", _fake)
    monkeypatch.setattr(os_update, "_run", lambda argv, t: _R())
    r = os_update.fix_access("root", "pw")
    assert r["status"] == "SUCCESS"
    argv, password, max_prompts = calls[0]
    assert argv[:3] == ["su", "root", "-c"] and argv[3].startswith("sh -c ")
    assert password == "pw" and max_prompts == 1
    assert "pw" not in argv[3].split()  # never on the command line


def test_fix_access_sudo_user_goes_through_sudo(monkeypatch):
    state = _blocked(monkeypatch)
    calls = []

    def _fake(argv, password, max_prompts, timeout):
        calls.append((argv, max_prompts))
        state["blocked"] = False
        return 0, ""

    class _R:
        returncode = 0
    monkeypatch.setattr(os_update, "_run_with_password", _fake)
    monkeypatch.setattr(os_update, "_run", lambda argv, t: _R())
    assert os_update.fix_access("admin", "pw")["status"] == "SUCCESS"
    argv, max_prompts = calls[0]
    assert argv[1] == "admin" and argv[3].startswith("sudo -S ") and max_prompts == 2


def test_fix_access_reports_a_wrong_password(monkeypatch):
    _blocked(monkeypatch)
    monkeypatch.setattr(os_update, "_run_with_password", lambda *a: (1, "su: Authentication failure"))
    r = os_update.fix_access("root", "bad")
    assert r["status"] == "ERROR" and "Authentication failure" in r["message"]


def test_fix_access_refuses_bad_input(monkeypatch):
    _blocked(monkeypatch)
    assert os_update.fix_access("root; rm -rf /", "pw")["status"] == "ERROR"
    assert os_update.fix_access("root", "")["status"] == "ERROR"


# ── a repository that 404s is named, not left as a transient-looking apt error ─
_APT_404 = ("E: Failed to fetch http://security.debian.org/debian-security/pool/x.deb  "
            "404  Not Found [IP: 151.101.2.132 80]\n"
            "E: Unable to fetch some archives, maybe run apt-get update")


def test_apply_names_a_dead_repository_when_apt_gets_a_404(root_node, monkeypatch):
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))

    class _R404:
        returncode = 100
        stdout = ""
        stderr = _APT_404
    monkeypatch.setattr(os_update, "_run", lambda argv, t: _OkRun() if "dpkg" in argv else _R404())
    r = os_update.apply_updates()
    assert r["status"] == "ERROR" and "404" in r["message"]
    assert "past end of support" in r["message"] and "fix the apt sources" in r["message"]


def test_apply_leaves_other_apt_failures_unexplained(root_node, monkeypatch):
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))

    class _RLock:
        returncode = 100
        stdout = ""
        stderr = "E: Could not get lock /var/lib/dpkg/lock-frontend"
    monkeypatch.setattr(os_update, "_run", lambda argv, t: _RLock())
    r = os_update.apply_updates()
    assert r["status"] == "ERROR" and "end of support" not in r["message"]


def test_check_warns_about_a_dead_repository_when_the_refresh_404s(root_node, monkeypatch):
    monkeypatch.setattr(os_update, "_privilege_blocker", lambda: "")

    class _R:
        def __init__(self, rc, err="", out=""):
            self.returncode, self.stderr, self.stdout = rc, err, out

    monkeypatch.setattr(os_update, "_run", lambda argv, t: _R(100, _APT_404)
                        if "update" in argv else _R(0))
    r = os_update.check_updates(refresh=True)
    assert any("past end of support" in w for w in r["warnings"])


@pytest.mark.parametrize("packages", [None, ["openssl"]])
@pytest.mark.parametrize(("rc", "error"), [
    (100, _APT_404), (0, "W: Some index files failed to download"),
    (1, "sudo: unable to change to root gid: Operation not permitted"),
])
def test_failed_refresh_keeps_inventory_but_never_installs(root_node, monkeypatch, packages, rc, error):
    """Full and selective upgrades require fresh indexes, even on an older helper."""
    calls = []

    def run(argv, timeout):
        """Return cached inventory alongside the refresh failure."""
        calls.append(argv)
        if "update" in argv:
            return subprocess.CompletedProcess(argv, rc, "", error)
        return subprocess.CompletedProcess(argv, 0, "openssl/stable 2 amd64 [upgradable from: 1]\n", "")

    monkeypatch.setattr(os_update, "_run", run)
    check = os_update.check_updates()
    assert check["count"] == 1 and check["apply_blocker"]
    assert "fix_access" not in check["features"]
    assert os_update.apply_updates(packages)["status"] == "ERROR"
    assert not any("dist-upgrade" in cmd or "install" in cmd for cmd in calls)


def test_lists_lock_retries_within_original_timeout(root_node, monkeypatch):
    """A competing role can finish refreshing before this check retries."""
    calls = []
    now = [0]
    monkeypatch.setattr(os_update.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(os_update.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))

    def run(argv, timeout):
        """Release the lists lock on the second attempt."""
        calls.append(timeout)
        if len(calls) == 1:
            return subprocess.CompletedProcess(argv, 100, "", "E: Could not get lock /var/lib/apt/lists/lock")
        return _OkRun()

    monkeypatch.setattr(os_update, "_run", run)
    assert os_update._refresh_lists().returncode == 0
    assert len(calls) == 2 and 0 < calls[1] < calls[0] <= os_update.CHECK_TIMEOUT_S


def test_dpkg_journal_is_repaired_only_during_apply(root_node, monkeypatch):
    """Checks are read-only; an apply recovers before upgrading."""
    calls = _recording_run(monkeypatch)
    journal = ["0000"]
    monkeypatch.setattr(os_update.os, "listdir", lambda path: journal)
    check = os_update.check_updates(refresh=False)
    assert not check["apply_blocker"] and any("resumed" in w for w in check["warnings"])
    assert not any("--configure" in cmd for cmd in calls)

    def run(argv, timeout):
        """Complete the journal when configuration runs."""
        calls.append(argv)
        if "--configure" in argv:
            journal.clear()
        return _OkRun()

    monkeypatch.setattr(os_update, "_run", run)
    assert os_update.apply_updates()["status"] == "SUCCESS"
    configure = next(i for i, cmd in enumerate(calls) if "--configure" in cmd)
    upgrade = next(i for i, cmd in enumerate(calls) if "dist-upgrade" in cmd)
    assert configure < upgrade


@pytest.mark.parametrize("packages", [None, ["openssl"]])
def test_failed_dpkg_configuration_stops_upgrade(root_node, monkeypatch, packages):
    """A failed recovery never proceeds to full or selected upgrades."""
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    calls = []

    def run(argv, timeout):
        """Fail the recovery step."""
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "package configuration failed")

    monkeypatch.setattr(os_update, "_run", run)
    result = os_update.apply_updates(packages)
    assert result["status"] == "ERROR" and "package configuration failed" in result["message"]
    assert len(calls) == 1 and "--configure" in calls[0]


@pytest.mark.parametrize("lock_error", [
    "dpkg: error: dpkg frontend lock is locked by another process",
    "dpkg: error: dpkg database lock was locked by another process",
    "dpkg: error: dpkg frontend lock was locked by apt process with pid 123",
    "dpkg: error: dpkg database lock was locked by <unknown> process with pid 123",
])
def test_dpkg_lock_is_retried_without_removing_lock_files(root_node, monkeypatch, lock_error):
    """Wait for a recognized competing dpkg process, then retry."""
    calls = []
    now = [0]
    monkeypatch.setattr(os_update.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(os_update.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))

    def run(argv, timeout):
        """Release the lock on the second attempt."""
        calls.append(argv)
        return subprocess.CompletedProcess(
            argv, 2 if len(calls) == 1 else 0, "", lock_error if len(calls) == 1 else "")

    monkeypatch.setattr(os_update, "_run", run)
    assert os_update._configure_dpkg().returncode == 0
    assert len(calls) == 2 and all("--configure" in cmd for cmd in calls)
    assert calls[0][:3] == ["env", "LC_ALL=C", "dpkg"]


def test_legacy_helper_does_not_make_an_interrupted_node_patchable(monkeypatch):
    """A node with an old privileged helper needs an authenticated upgrade."""
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    monkeypatch.setattr(os_update, "_privilege_blocker", lambda: "")
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))
    monkeypatch.setattr(os_update.os, "listdir", lambda path: ["0001"])
    monkeypatch.setattr(os_update, "_supports_dpkg_configure", lambda: False)
    calls = _recording_run(monkeypatch)
    check = os_update.check_updates(refresh=False)
    assert "Fix access" in check["apply_blocker"] and "fix_access" in check["features"]
    assert os_update.apply_updates()["status"] == "ERROR"
    assert not any("--configure" in cmd or "dist-upgrade" in cmd for cmd in calls)


def test_unrelated_error_mentioning_dpkg_lock_is_not_retried(root_node, monkeypatch):
    """Only dpkg's own lock error is safe to retry."""
    run = Mock(return_value=subprocess.CompletedProcess(
        [], 1, "", "package script: dpkg frontend lock was locked by apt process with pid 123"))
    monkeypatch.setattr(os_update, "_run", run)
    assert os_update._configure_dpkg().returncode == 1
    assert run.call_count == 1


@pytest.mark.parametrize("error", [PermissionError(), FileNotFoundError()])
def test_unreadable_dpkg_journal_still_blocks(root_node, monkeypatch, error):
    """An unreadable journal is not treated as an interrupted transaction."""
    monkeypatch.setattr(os_update.os, "listdir", Mock(side_effect=error))
    assert "cannot inspect dpkg" in os_update.apply_updates()["message"]


def test_successful_configuration_with_remaining_journal_stops_upgrade(root_node, monkeypatch):
    """Never install when dpkg reports success but its journal remains unfinished."""
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    monkeypatch.setattr(os_update.os, "listdir", lambda path: ["0001"])
    calls = _recording_run(monkeypatch)
    assert "could not be verified" in os_update.apply_updates()["message"]
    assert len(calls) == 1 and "--configure" in calls[0]


def test_selected_packages_are_rechecked_after_configuration(root_node, monkeypatch):
    """Already-unpacked selected packages must not be fetched again."""
    checks = Mock(side_effect=[_pending("openssl")(), _pending()()])
    monkeypatch.setattr(os_update, "check_updates", checks)
    calls = _recording_run(monkeypatch)
    result = os_update.apply_updates(["openssl"])
    assert result["status"] == "SUCCESS" and result["skipped"] == ["openssl"]
    assert len(calls) == 1 and "--configure" in calls[0]


def test_old_helper_preserves_healthy_patching_with_visible_warning(monkeypatch):
    """Older root-owned helpers remain compatible until updated by the operator."""
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    monkeypatch.setattr(os_update, "_privilege_blocker", lambda: "")
    monkeypatch.setattr(os_update, "_supports_dpkg_configure", lambda: False)
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    monkeypatch.setattr(os_update.os, "listdir", lambda path: [])
    monkeypatch.setattr(os_update, "_reboot_required", lambda: False)
    calls = _recording_run(monkeypatch)
    result = os_update.apply_updates()
    assert result["status"] == "SUCCESS" and "cannot repair" in result["output"]
    assert len(calls) == 1 and "dist-upgrade" in calls[0]


def test_legacy_helper_warning_survives_long_upgrade_output(monkeypatch):
    """The operator still sees that automatic recovery was unavailable."""
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    monkeypatch.setattr(os_update, "_privilege_blocker", lambda: "")
    monkeypatch.setattr(os_update, "_supports_dpkg_configure", lambda: False)
    monkeypatch.setattr(os_update, "detect_capability", lambda: dict(_ELIGIBLE))
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    monkeypatch.setattr(os_update.os, "listdir", lambda path: [])
    monkeypatch.setattr(os_update, "_reboot_required", lambda: False)
    monkeypatch.setattr(os_update, "_run", lambda argv, timeout:
                        subprocess.CompletedProcess(argv, 0, "x" * 8000, ""))
    result = os_update.apply_updates()
    assert "cannot repair" in result["output"] and len(result["output"]) <= 4000


def test_unfinished_journal_after_upgrade_is_not_reported_as_success(root_node, monkeypatch):
    """Post-upgrade verification still checks the journal."""
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    monkeypatch.setattr(os_update, "_dpkg_blocker", Mock(side_effect=["", os_update._DPKG_PENDING]))
    _recording_run(monkeypatch)
    result = os_update.apply_updates()
    assert result["status"] == "ERROR" and "could not be verified" in result["message"]


def test_failed_listing_is_not_a_successful_selective_skip(root_node, monkeypatch):
    """A broken apt list cannot establish that a selected package is current."""
    monkeypatch.setattr(os_update, "_run", lambda argv, timeout:
                        subprocess.CompletedProcess(argv, 100 if "list" in argv else 0, "", ""))
    assert os_update.apply_updates(["openssl"])["status"] == "ERROR"


def test_helper_probe_is_unprivileged(monkeypatch):
    """The capability-restricted AB service can probe without sudo."""
    monkeypatch.setattr(os_update, "_is_root", lambda: False)
    run = Mock(return_value=subprocess.CompletedProcess([], 0, "dpkg-configure-v1\n", ""))
    monkeypatch.setattr(os_update, "_run", run)
    assert os_update._supports_dpkg_configure()
    assert run.call_args.args[0] == [os_update.HELPER, "supports-configure"]


def test_recovery_and_upgrade_share_timeout(root_node, monkeypatch):
    """Recovery time reduces the time available for the upgrade."""
    now = [0.0]
    monkeypatch.setattr(os_update.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    calls = []

    def run(argv, timeout):
        calls.append((argv, timeout))
        if "--configure" in argv:
            now[0] += 100
        return _OkRun()

    monkeypatch.setattr(os_update, "_run", run)
    assert os_update.apply_updates()["status"] == "SUCCESS"
    assert calls[-1][1] == os_update.APPLY_TIMEOUT_S - 100


def test_exhausted_recovery_budget_never_starts_upgrade(root_node, monkeypatch):
    """Do not start apt after recovery consumes the allotted time."""
    now = [0.0]
    monkeypatch.setattr(os_update.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    calls = []

    def run(argv, timeout):
        calls.append(argv)
        now[0] += os_update.APPLY_TIMEOUT_S
        return _OkRun()

    monkeypatch.setattr(os_update, "_run", run)
    result = os_update.apply_updates()
    assert result["status"] == "ERROR" and "upgrade was not started" in result["message"]
    assert len(calls) == 1 and "--configure" in calls[0]


def test_dpkg_lock_exhaustion_stops_without_upgrading(root_node, monkeypatch):
    """A persistently held dpkg lock is reported without deleting it."""
    now = [0.0]
    monkeypatch.setattr(os_update.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(os_update.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))
    monkeypatch.setattr(os_update, "_APPLY_LOCK_TIMEOUT_S", 5)
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    calls = []

    def run(argv, timeout):
        calls.append(argv)
        return subprocess.CompletedProcess(
            argv, 2, "", "dpkg: error: dpkg frontend lock was locked by another process")

    monkeypatch.setattr(os_update, "_run", run)
    assert os_update.apply_updates()["status"] == "ERROR"
    assert len(calls) == 2 and all("--configure" in cmd for cmd in calls)


def test_dpkg_timeout_does_not_run_upgrade(root_node, monkeypatch):
    """A timed-out recovery leaves the outcome unknown and never starts apt."""
    monkeypatch.setattr(os_update, "check_updates", _pending("openssl"))
    run = Mock(side_effect=subprocess.TimeoutExpired("dpkg", 1))
    monkeypatch.setattr(os_update, "_run", run)
    result = os_update.apply_updates()
    assert result["status"] == "ERROR" and "mid-configuration" in result["message"]
    assert run.call_count == 1
