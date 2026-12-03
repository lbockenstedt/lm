"""Source checks for the Remote USB child view and its navigation wiring."""

from pathlib import Path


_LM_ROOT = Path(__file__).resolve().parents[2]
_LM_VIEW = (_LM_ROOT / "WebUI" / "sim-views.js").read_text()
_MAIN = (_LM_ROOT / "WebUI" / "main.js").read_text()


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
