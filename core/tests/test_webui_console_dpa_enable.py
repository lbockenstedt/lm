"""The role loader directs DPA setup through the vault-backed Console page."""

import os
import re
from webui_src import main_js_source


MAIN_JS = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "..", "WebUI", "main.js"))


def _fn(name):
    """Brace-balanced body of an `(async) function <name>(` in main.js."""
    src = main_js_source()
    start = src.index(f"function {name}(")
    depth = 0
    for i in range(src.index("{", start), len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unbalanced function {name}")


def test_modal_directs_console_dpa_to_console_page():
    body = _fn("showLoadRoleModal")
    assert 'id="console-dpa-cfg"' in body
    assert "Credential Vault password" in body
    assert 'id="crole-dpa-enabled"' not in body


def test_dpa_panel_is_shown_only_for_the_console_role():
    body = _fn("syncNetboxCreds")
    assert "document.querySelector('.role-check[value=\"console\"]')" in body
    assert "document.getElementById('console-dpa-cfg')" in body
def test_loadrole_does_not_enable_dpa():
    body = _fn("loadRole")
    assert "console_dpa_enabled" not in body
