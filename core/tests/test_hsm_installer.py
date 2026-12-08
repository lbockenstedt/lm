"""Execute only the isolated credential-setup fragment, never the installer."""
import os
from pathlib import Path
import subprocess

import pytest
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("mode", ["hsm", "hsm-with-raw", "existing-raw"])
def test_installer_preserves_hsm_custody_without_generating_raw_fallback(tmp_path, mode):
    """Reinstall must preserve the recovered boot keyring or fail before downgrade."""
    env_file = tmp_path / ".env"
    if mode.startswith("hsm"):
        text = ("LM_HSM_KEYRING=/example/keyring.json\nLM_HSM_CONTEXT=context\n"
                "LM_HSM_KEYRING_SHA256=digest\n")
    else:
        text = "LM_FERNET_KEY=" + Fernet.generate_key().decode() + "\n"
    if mode == "hsm-with-raw":
        text += "LM_FERNET_KEY=" + Fernet.generate_key().decode() + "\n"
    env_file.write_text(text)
    binary = tmp_path / "core/venv/bin/python3"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n[ \"$1\" = '-m' ] && [ \"$2\" = 'pip' ] || exit 99\n"
                      'touch "$BASE_DIR/sdk-installed"\n')
    binary.chmod(0o700)
    source = (ROOT / "install_all.sh").read_text()
    fragment = source.split("# --- Step B2: Ensure Hub credentials", 1)[1]
    fragment = fragment.split("# Local-only install token", 1)[0].split("\n", 1)[1]
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("LM_", "AZURE_", "OCI_"))}
    environment["BASE_DIR"] = str(tmp_path)
    script = "set -eu\nHSM_SUPPORT=false\nlog_c() { :; }\n" + fragment
    result = subprocess.run(["bash"], input=script, text=True, capture_output=True,
                            env=environment, timeout=10)
    assert env_file.read_text() == text
    if mode == "hsm-with-raw":
        assert result.returncode == 1
        assert not (tmp_path / "sdk-installed").exists()
    else:
        assert result.returncode == 0, result.stderr
        assert (tmp_path / "sdk-installed").exists() == (mode == "hsm")
