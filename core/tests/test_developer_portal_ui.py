"""Static security checks for the standalone Developer portal UI."""

import re
from html.parser import HTMLParser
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


def test_unintegrated_developer_controls_are_disabled():
    """SSO, environment selection and creation cannot claim unintegrated behavior."""
    class DisabledControls(HTMLParser):
        """Track whether each identified control inherits disabled state."""

        def __init__(self):
            super().__init__()
            self.disabled_fieldset = False
            self.controls = {}

        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            if tag == "fieldset":
                self.disabled_fieldset = "disabled" in attributes
            if tag in ("input", "select", "button") and "id" in attributes:
                self.controls[attributes["id"]] = (
                    "disabled" in attributes or self.disabled_fieldset
                )

        def handle_endtag(self, tag):
            if tag == "fieldset":
                self.disabled_fieldset = False

    parser = DisabledControls()
    parser.feed((PORTAL / "index.html").read_text())
    for control in (
        "entra-login", "environment-selection", "connect-environment", "pr-to-dev", "branch-mode",
        "branch-name", "base-branch", "create-environment",
    ):
        assert parser.controls[control] is True
    assert parser.controls["admin-password"] is False


def test_primary_button_color_has_sufficient_white_text_contrast():
    """The hub's primary color supports WCAG AA contrast for normal-size text."""
    css = (PORTAL / "portal.css").read_text()
    match = re.search(r"--green:\s*#([0-9a-fA-F]{6})\s*;", css)
    assert match
    rgb = [int(match.group(1)[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
              for value in rgb]
    luminance = sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))
    assert 1.05 / (luminance + 0.05) >= 4.5
