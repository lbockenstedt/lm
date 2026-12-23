"""Static security checks for the standalone Developer portal UI."""

from pathlib import Path


PORTAL = Path(__file__).resolve().parents[2] / "developer" / "portal"


def test_ui_uses_same_origin_cookie_and_does_not_store_or_invent_identity():
    """Setup UI uses the host session and never accepts client-side identity claims."""
    source = (PORTAL / "portal.js").read_text()
    assert 'credentials: "same-origin"' in source
    assert "/api/setup/enroll" in source
    assert "/api/setup/azure-config" in source
    assert "localStorage" not in source
    assert "sessionStorage" not in source
    assert "auth_type" not in source
    assert "actor:" not in source


def test_ui_renders_untrusted_values_as_text_and_has_no_inline_handlers():
    """Server-provided values are inserted as text, never executable markup."""
    source = (PORTAL / "portal.js").read_text()
    markup = (PORTAL / "index.html").read_text()
    assert "textContent" in source
    assert "innerHTML" not in source
    assert "onclick=" not in markup.lower()
    assert 'type="module"' in markup


def test_ui_discloses_saved_config_is_not_active_and_no_fake_environments():
    """UI does not imply Entra activation or invent manager-backed instances."""
    source = (PORTAL / "portal.js").read_text()
    markup = (PORTAL / "index.html").read_text()
    assert "auth_available: false" not in source
    assert "Entra sign-in is inactive" in source
    assert "No placeholder environments are shown." in markup
