"""Synthetic, private tests for the disabled browser enrollment prototype."""

import hashlib
import http.client
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from developer.portal.setup_server import (
    LoopbackSetupServer,
    SetupError,
    approve_browser_enrollment,
    complete_enrollment,
    get_setup_status,
    issue_enrollment_proof,
)

PROOF = "a" * 64
FINGERPRINT = hashlib.sha256(PROOF.encode()).hexdigest()
PASSWORD = "synthetic enrollment password"
PORTAL_JS = Path(__file__).resolve().parents[2] / "developer/portal/portal.js"


def test_form_is_hidden_before_any_script_runs():
    """A failed or blocked script cannot display the legacy proof form."""
    markup = PORTAL_JS.with_name("index.html").read_text()
    assert '<form id="enrollment-form" hidden>' in markup
    assert "Do not enter a proof or password" in markup


def test_fingerprint_approval_is_disabled_single_use_and_expiring(tmp_path):
    """Approval stores no proof and cannot be consumed without the test-only switch."""
    state = str(tmp_path / "state.json")
    approve_browser_enrollment(state, FINGERPRINT, now=1000)
    persisted = Path(state).read_text()
    assert PROOF not in persisted
    assert FINGERPRINT in persisted
    with pytest.raises(SetupError):
        complete_enrollment(state, PROOF, PASSWORD, now=1001)
    with pytest.raises(SetupError):
        complete_enrollment(state, "b" * 64, PASSWORD, now=1001, allow_browser_enrollment=True)
    with pytest.raises(SetupError):
        approve_browser_enrollment(state, FINGERPRINT, now=1001)
    with pytest.raises(SetupError):
        complete_enrollment(state, PROOF, PASSWORD, now=1900, allow_browser_enrollment=True)
    assert get_setup_status(state)["setup_required"]
    complete_enrollment(state, PROOF, PASSWORD, now=1899, allow_browser_enrollment=True)
    with pytest.raises(SetupError):
        complete_enrollment(state, PROOF, PASSWORD, now=1899, allow_browser_enrollment=True)
    with pytest.raises(SetupError):
        approve_browser_enrollment(state, FINGERPRINT, now=1901)
    assert PASSWORD not in Path(state).read_text()


@pytest.mark.parametrize("fingerprint", ["", "A" * 64, "z" * 64, "a" * 63, "a" * 65, None])
def test_invalid_fingerprints_are_not_approved(tmp_path, fingerprint):
    """Only exactly formatted SHA-256 fingerprints enter state."""
    state = str(tmp_path / "state.json")
    with pytest.raises(SetupError):
        approve_browser_enrollment(state, fingerprint)
    assert not Path(state).exists()


def test_legacy_and_browser_approvals_do_not_replace_each_other(tmp_path):
    """Concurrent bootstrap mechanisms cannot silently replace an active proof."""
    state = str(tmp_path / "state.json")
    issue_enrollment_proof(state, now=1000)
    with pytest.raises(SetupError):
        approve_browser_enrollment(state, FINGERPRINT, now=1001)
    approve_browser_enrollment(state, FINGERPRINT, now=1900)
    with pytest.raises(SetupError):
        issue_enrollment_proof(state, now=1901)


def test_concurrent_approvals_and_enrollments_have_one_winner(tmp_path):
    """Only one fingerprint and one password can win under the shared state lock."""
    state = str(tmp_path / "state.json")
    proofs = ["a" * 64, "b" * 64]
    gate = threading.Barrier(2)
    outcomes = []

    def approve(proof):
        gate.wait()
        try:
            approve_browser_enrollment(state, hashlib.sha256(proof.encode()).hexdigest(), now=1000)
            outcomes.append(proof)
        except SetupError:
            outcomes.append(None)

    threads = [threading.Thread(target=approve, args=(proof,)) for proof in proofs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    winners = [result for result in outcomes if result is not None]
    assert len(winners) == 1
    gate = threading.Barrier(2)
    outcomes.clear()

    def enroll():
        gate.wait()
        try:
            complete_enrollment(state, winners[0], PASSWORD, now=1001, allow_browser_enrollment=True)
            outcomes.append("accepted")
        except SetupError:
            outcomes.append("denied")

    threads = [threading.Thread(target=enroll) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert sorted(outcomes) == ["accepted", "denied"]


def test_concurrent_processes_cannot_replace_approval(tmp_path):
    """The state-file lock also protects approvals made by separate processes."""
    state = str(tmp_path / "state.json")
    script = """
import sys
from developer.portal.setup_server import approve_browser_enrollment, SetupError
sys.stdin.readline()
try:
    approve_browser_enrollment(sys.argv[1], sys.argv[2], now=1000)
except SetupError:
    sys.exit(3)
"""
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, state, fingerprint],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for fingerprint in (FINGERPRINT, hashlib.sha256(("b" * 64).encode()).hexdigest())
    ]
    try:
        for process in processes:
            process.stdin.write("\n")
            process.stdin.flush()
        for process in processes:
            _stdout, stderr = process.communicate(timeout=10)
            assert process.returncode in (0, 3), stderr
        assert sorted(process.returncode for process in processes) == [0, 3]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def test_http_requires_same_origin_and_never_approves_from_browser(tmp_path, capsys):
    """The HTTP server exposes no approval API and never logs submitted secrets."""
    state = str(tmp_path / "state.json")
    approve_browser_enrollment(state, FINGERPRINT)
    server = LoopbackSetupServer(("127.0.0.1", 0), state, browser_enrollment_enabled=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/api/setup/status")
        response = connection.getresponse()
        assert json.loads(response.read())["browser_enrollment_available"] is True
        payload = json.dumps({"proof": PROOF, "password": PASSWORD, "password_confirm": PASSWORD})
        connection.request("POST", "/api/setup/enroll", payload, {"Origin": "https://evil.example"})
        response = connection.getresponse()
        assert response.status == 403
        response.read()
        connection.request("POST", "/api/setup/approve", "{}", {"Origin": origin})
        response = connection.getresponse()
        assert response.status == 404
        response.read()
        connection.request("POST", "/api/setup/enroll", payload, {"Origin": origin})
        response = connection.getresponse()
        assert response.status == 201
        body = response.read().decode()
        assert PROOF not in body and PASSWORD not in body
        assert PROOF not in Path(state).read_text() and PASSWORD not in Path(state).read_text()
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    output = capsys.readouterr().out
    assert PROOF not in output and PASSWORD not in output


def test_http_rejects_browser_proof_when_not_explicitly_enabled(tmp_path):
    """The actual default server cannot redeem a browser fingerprint approval."""
    state = str(tmp_path / "state.json")
    approve_browser_enrollment(state, FINGERPRINT)
    server = LoopbackSetupServer(("127.0.0.1", 0), state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/api/setup/status")
        response = connection.getresponse()
        assert json.loads(response.read())["browser_enrollment_available"] is False
        payload = json.dumps({"proof": PROOF, "password": PASSWORD, "password_confirm": PASSWORD})
        connection.request("POST", "/api/setup/enroll", payload, {"Origin": f"http://127.0.0.1:{port}"})
        response = connection.getresponse()
        assert response.status == 403
        response.read()
        assert get_setup_status(state)["setup_required"]
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize("enabled", [False, True])
def test_browser_prototype_is_disabled_or_uses_its_own_proof(enabled):
    """Execute both default-disabled and synthetic prototype browser paths."""
    script = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const { webcrypto, createHash } = require("node:crypto");
const enabled = process.argv[2] === "on";
globalThis.crypto = webcrypto;
const elements = new Map();
globalThis.document = { querySelector(selector) {
  if (!elements.has(selector)) elements.set(selector, {
    hidden: true, disabled: false, value: "", textContent: "",
    classList: { toggle() {} },
    addEventListener(name, callback) { this[name] = callback; },
  });
  return elements.get(selector);
}};
let sent;
globalThis.fetch = async (path, options) => {
  if (path === "/api/setup/enroll") sent = JSON.parse(options.body);
  return { ok: true, status: path.endsWith("enroll") ? 201 : 200,
    headers: { get: () => "application/json" },
    json: async () => path.endsWith("status")
      ? { setup_required: true, browser_enrollment_available: enabled }
      : { csrf_token: "synthetic-csrf" } };
};
vm.runInThisContext(fs.readFileSync(process.argv[1], "utf8"));
(async () => {
  for (let i = 0; i < 200 && (!elements.get("#enrollment") || elements.get("#enrollment").hidden); i++)
    await new Promise(resolve => setTimeout(resolve, 10));
  if (!enabled) {
    if (!elements.get("#enrollment-form").hidden) throw Error("unsafe form visible by default");
    if (elements.get("#notice").textContent.includes("console")) throw Error("unsafe proof instructions");
    return;
  }
  const field = elements.get("#browser-fingerprint");
  if (!field || !/^[0-9a-f]{64}$/.test(field.textContent)) throw Error("fingerprint missing");
  if (!elements.get("#proof").disabled) throw Error("manual proof field enabled");
  document.querySelector("#first-password").value = "synthetic enrollment password";
  document.querySelector("#confirm-password").value = "synthetic enrollment password";
  await elements.get("#enrollment-form").submit({ preventDefault() {} });
  if (!sent || !/^[0-9a-f]{64}$/.test(sent.proof)) throw Error("proof missing");
  if (createHash("sha256").update(sent.proof).digest("hex") !== field.textContent)
    throw Error("fingerprint does not match proof");
  if (elements.get("#proof").value.includes(sent.proof)) throw Error("proof leaked to DOM");
})().catch(error => { console.error(error.message); process.exitCode = 1; });
"""
    result = subprocess.run(
        ["node", "-e", script, str(PORTAL_JS), "on" if enabled else "off"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == 0, result.stderr
