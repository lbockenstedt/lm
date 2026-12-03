"""Source checks for the Remote USB child view and its navigation wiring."""

import json
import subprocess
import textwrap
from pathlib import Path

import pytest


_LM_ROOT = Path(__file__).resolve().parents[2]
_LM_VIEW = (_LM_ROOT / "WebUI" / "sim-views.js").read_text()
_MAIN = (_LM_ROOT / "WebUI" / "main.js").read_text()


def _run_cs_remote_usb_pairs(agent_data):
    """Execute the actual pair renderer with minimal browser helper fixtures."""
    cs_escape_fixture = textwrap.dedent("""\
        function csEscape(s) {
            if (s == null || s === false) return '';
            return String(s)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }
        function csEmpty(msg, hint) {
            return '<div class="py-16 text-center">'
                + '<p class="text-slate-500 text-sm">' + csEscape(msg) + '</p>'
                + (hint ? '<p class="text-slate-500 text-xs mt-2">' + csEscape(hint) + '</p>' : '')
                + '</div>';
        }
    """)

    # Isolate this renderer using the next top-level function boundary.
    func_body = "function csRemoteUsbPairs(agents) {" + _LM_VIEW.split(
        "function csRemoteUsbPairs(agents) {", 1
    )[1].split("// Bind one delegated handler", 1)[0]

    script = textwrap.dedent(f"""\
        {cs_escape_fixture}
        {func_body}
        var result = csRemoteUsbPairs({json.dumps(agent_data)});
        console.log(result);
    """)

    result = subprocess.run(
        ['node', '-e', script],
        capture_output=True, text=True, timeout=10, check=True,
    )
    return result.stdout.strip()


def test_remote_usb_child_view_is_reachable_and_guarded_in_both_copies():
    """Keep the renamed VM Server view wired and tenant-stale guarded."""
    assert "'Remote USB'" in _MAIN
    assert "['VM Server::Remote USB']" in _LM_VIEW
    assert "csRemoteUsbIsCurrent" in _LM_VIEW
    assert "currentSubChild === 'Remote USB'" in _LM_VIEW


def test_remote_usb_api_rejects_malformed_success_responses():
    """Surface invalid JSON to the view's normal error feedback."""
    expected = "throw new Error('Remote USB response was not valid JSON')"
    assert expected in _LM_VIEW


def test_remote_usb_pairing_form_is_not_refreshed_by_telemetry():
    """Keep unsaved pairing form values intact during telemetry updates."""
    no_refresh = _LM_VIEW.split("const CS_NO_REFRESH = new Set([", 1)[1].split("]);", 1)[0]
    assert "'VM Server::Remote USB'" in no_refresh


def test_remote_usb_structured_rollback_errors_show_the_outcome():
    """Render the rollback state instead of exposing an object as [object Object]."""
    assert "function csRemoteUsbErrorMessage(detail, fallback)" in _LM_VIEW
    assert "detail.compensation || {}" in _LM_VIEW
    assert "csRemoteUsbErrorMessage(data && data.detail, fallback)" in _LM_VIEW


def test_remote_usb_missing_delivery_status_is_not_reported_as_success():
    """Require both known host outcomes before showing an acknowledged toast."""
    assert "delivery.length !== 2" in _LM_VIEW
    assert "knownDeliveryStatuses.has(item.status)" in _LM_VIEW
    assert "delivery status is incomplete; verify both hosts." in _LM_VIEW
    delivery = _LM_VIEW.split("const failed = delivery.some", 1)[1]
    assert delivery.index("if (failed)") < delivery.index("if (incomplete)")


def test_remote_usb_missing_runtime_status_is_not_reported_as_waiting():
    """Distinguish unavailable or unreported agents from a waiting state."""
    assert "remote.runtime_status || 'not reported'" in _LM_VIEW
    assert ": 'unavailable'" in _LM_VIEW


def test_remote_usb_docs_cover_setup_and_network_safety():
    """Keep operator docs explicit about first setup and USB/IP exposure."""
    cs_docs = (_LM_ROOT / "docs" / "cs.md").read_text()
    pxmx_docs = (_LM_ROOT / "docs" / "pxmx.md").read_text()
    assert "Remote USB" in cs_docs
    assert "USB/IP is unauthenticated and unencrypted" in cs_docs
    assert "never expose TCP 3240 publicly" in cs_docs
    assert "installs `usbip` and `nftables`" in pxmx_docs


def test_remote_usb_pairs_runtime_messages_rendered_with_labels():
    """Exporter and importer runtime_message appear as labeled diagnostic rows."""
    agents = [
        {
            "agent_id": "exp-1",
            "name": "ExporterHost",
            "offline": False,
            "remote_usb": {
                "paired_importers": [
                    {"agent_id": "imp-1", "address": "10.0.0.2"},
                ],
                "runtime_status": "connected",
                "runtime_message": "<script>alert('xss')</script> & \"quotes\"",
            },
        },
        {
            "agent_id": "imp-1",
            "name": "ImporterHost",
            "offline": False,
            "remote_usb": {
                "runtime_status": "connected",
                "runtime_message": "device attached successfully",
            },
        },
    ]
    html = _run_cs_remote_usb_pairs(agents)
    # Both labeled messages should appear
    assert "Exporter:" in html
    assert "Importer:" in html
    # Script tags must be escaped — no raw <script> in output
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    # Ampersand must be escaped
    assert "&amp;" in html
    assert "&quot;quotes&quot;" in html
    assert "alert" in html
    assert "&#39;" in html  # single quotes escaped
    assert "device attached successfully" in html


def test_remote_usb_pairs_importer_only_error_shows_exporter_status():
    """When exporter has no runtime_message, only importer message renders."""
    agents = [
        {
            "agent_id": "exp-1",
            "name": "ExporterHost",
            "offline": False,
            "remote_usb": {
                "paired_importers": [
                    {"agent_id": "imp-1", "address": "10.0.0.2"},
                ],
                "runtime_status": "connected",
            },
        },
        {
            "agent_id": "imp-1",
            "name": "ImporterHost",
            "offline": False,
            "remote_usb": {
                "runtime_status": "error",
                "runtime_message": "USB device not found",
            },
        },
    ]
    html = _run_cs_remote_usb_pairs(agents)
    # Exporter status label present, but no "Exporter:" diagnostic row
    assert "Exporter:" not in html
    assert "Importer:" in html
    assert "USB device not found" in html


@pytest.mark.parametrize("messages", [{}, {"runtime_message": {"invalid": True}}])
def test_remote_usb_pairs_missing_messages_no_diagnostic_rows(messages):
    """Missing runtime_message on both sides produces no diagnostic rows."""
    agents = [
        {
            "agent_id": "exp-1",
            "name": "ExporterHost",
            "offline": False,
            "remote_usb": {
                "paired_importers": [
                    {"agent_id": "imp-1", "address": "10.0.0.2"},
                ],
                "runtime_status": "connected",
                **messages,
            },
        },
        {
            "agent_id": "imp-1",
            "name": "ImporterHost",
            "offline": False,
            "remote_usb": {
                "runtime_status": "connected",
                **messages,
            },
        },
    ]
    html = _run_cs_remote_usb_pairs(agents)
    assert "Exporter:" not in html
    assert "Importer:" not in html
    # Status should still render
    assert "connected / connected" in html


def test_remote_usb_pairs_unavailable_agent_no_crash():
    """Missing importer agent does not crash the rendering."""
    agents = [
        {
            "agent_id": "exp-1",
            "name": "ExporterHost",
            "offline": False,
            "remote_usb": {
                "paired_importers": [
                    {"agent_id": "nonexistent", "address": "10.0.0.99"},
                ],
                "runtime_status": "connected",
                "runtime_message": "exporter ready",
            },
        },
    ]
    html = _run_cs_remote_usb_pairs(agents)
    assert "Exporter:" in html
    assert "exporter ready" in html
    assert "Importer:" not in html
    assert "Agent unavailable" in html
