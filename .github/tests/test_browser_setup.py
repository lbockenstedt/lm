"""Tests for the Install browser step in .github/workflows/ci.yml.

The tests read the real run: script from ci.yml and execute it under
bash -e, with strict fake pip and python first on PATH. No browser or apt
install runs.
"""

import os
import pathlib
import subprocess
import textwrap

import pytest

CI_YML = pathlib.Path(__file__).resolve().parents[1] / "workflows" / "ci.yml"
STEP_MARKER = "      - name: Install browser for the WebUI smoke test\n"
RUN_MARKER = "        run: |\n"
WARNING = "::warning::playwright install-deps failed (apt mirror); using the runner's libraries"


def _step_script() -> str:
    """Return the run: script of the Install browser step as it is in ci.yml."""
    text = CI_YML.read_text()
    start = text.index(STEP_MARKER) + len(STEP_MARKER)
    section = text[start:text.index("      - name:", start)]
    return textwrap.dedent(section.split(RUN_MARKER, 1)[1])


def _write_fakes(tmp_path: pathlib.Path, *, pip_exit=0, probe_exit=0, browser_exit=0, installer_exit=0) -> None:
    """Write strict fake pip and python. Each call is logged; unknown calls exit 2."""
    log = tmp_path / "calls.log"
    pip = (
        "#!/usr/bin/env bash\n"
        f'echo "pip $*" >> "{log}"\n'
        "case \"$*\" in\n"
        '  "install playwright==1.64.1") exit ' + str(pip_exit) + " ;;\n"
        '  *) echo "unexpected pip: $*" >&2; exit 2 ;;\n'
        "esac\n"
    )
    python = (
        "#!/usr/bin/env bash\n"
        f'echo "python $*" >> "{log}"\n'
        "case \"$*\" in\n"
        "  -c*sync_api*) exit " + str(probe_exit) + " ;;\n"
        '  "-m playwright install chromium") exit ' + str(browser_exit) + " ;;\n"
        '  "-m playwright install-deps chromium") exit ' + str(installer_exit) + " ;;\n"
        '  *) echo "unexpected python: $*" >&2; exit 2 ;;\n'
        "esac\n"
    )
    for name, body in (("pip", pip), ("python", python)):
        path = tmp_path / name
        path.write_text(body)
        path.chmod(0o755)


def _run_step(tmp_path: pathlib.Path, **exits) -> subprocess.CompletedProcess:
    """Run the real ci.yml step under bash -e with the fakes first on PATH."""
    _write_fakes(tmp_path, **exits)
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}
    return subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", _step_script()],
        env=env, capture_output=True, text=True, timeout=15, check=False,
    )


def _calls(tmp_path: pathlib.Path) -> list[str]:
    """Return the logged fake invocations, one per line."""
    log = tmp_path / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_working_probe_installs_chromium_without_deps(tmp_path: pathlib.Path) -> None:
    """A launchable browser installs Chromium, probes it, and never calls install-deps."""
    result = _run_step(tmp_path, probe_exit=0)
    assert result.returncode == 0, result.stderr
    calls = _calls(tmp_path)
    assert "python -m playwright install chromium" in calls
    assert any(c.startswith("python -c") for c in calls)
    assert not any("install-deps" in c for c in calls)


def test_failed_probe_calls_install_deps_once(tmp_path: pathlib.Path) -> None:
    """A failed probe runs install-deps exactly once."""
    result = _run_step(tmp_path, probe_exit=1)
    assert result.returncode == 0, result.stderr
    assert sum("install-deps" in c for c in _calls(tmp_path)) == 1


def test_failed_install_deps_warns_and_passes(tmp_path: pathlib.Path) -> None:
    """A failed install-deps emits the exact warning and the step still returns 0."""
    result = _run_step(tmp_path, probe_exit=1, installer_exit=1)
    assert result.returncode == 0, result.stderr
    assert WARNING in result.stdout


@pytest.mark.parametrize(
    "pip_exit, browser_exit",
    [(1, 0), (0, 1)],
    ids=["pip-fails", "browser-install-fails"],
)
def test_setup_failure_is_not_masked_by_fallback(
    tmp_path: pathlib.Path, pip_exit: int, browser_exit: int
) -> None:
    """Under bash -e, a failed pip or browser install stops the step before the probe or install-deps."""
    result = _run_step(tmp_path, pip_exit=pip_exit, browser_exit=browser_exit, probe_exit=1)
    assert result.returncode != 0
    calls = _calls(tmp_path)
    assert not any(c.startswith("python -c") for c in calls)
    assert not any("install-deps" in c for c in calls)
