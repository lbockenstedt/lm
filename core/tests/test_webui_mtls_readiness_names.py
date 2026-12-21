"""System → Hub Status → mTLS "Per-spoke readiness": spoke/agent names render
UPPERCASE — the fleet-wide display convention that matches the ``_nodeLabel``
labels used everywhere else in the fleet UI.

The underlying value must stay intact so the ``title`` tooltip, copy/paste and
in-page search still work against the real spoke id. ``.toUpperCase()`` is
applied only inside the display span — never to the data feeding the tooltip
or any routing — so that's pinned too.
"""
from pathlib import Path
from webui_src import main_js_source

_MAIN = Path(__file__).resolve().parents[2] / "WebUI" / "main.js"
_SRC = main_js_source()


def _readiness_fn():
    i = _SRC.index("async function loadMtlsReadiness(")
    depth, j, started = 0, i, False
    while j < len(_SRC):
        if _SRC[j] == "{":
            depth += 1
            started = True
        elif _SRC[j] == "}":
            depth -= 1
            if started and depth == 0:
                return _SRC[i:j + 1]
        j += 1
    raise AssertionError("unterminated loadMtlsReadiness")


def test_name_span_is_uppercase_display():
    body = _readiness_fn()
    assert 'class="font-medium" title=' in body
    # The display span uppercases the name (fleet-wide convention); the class
    # and title affordances around it stay untouched.
    assert "escapeHtml(String(s.name || s.id).toUpperCase())" in body


def test_name_still_escaped():
    body = _readiness_fn()
    assert "escapeHtml(String(s.name || s.id).toUpperCase())" in body


def test_title_tooltip_keeps_the_raw_id():
    # The dot row's tooltip is how an operator maps a display name back to the
    # real spoke id — any display styling must not reach it.
    body = _readiness_fn()
    assert 'title="${escapeHtml(s.id)}"' in body


def test_display_transform_does_not_touch_the_data():
    # toUpperCase() is display-only: the raw values feeding the tooltip and any
    # copy/paste or routing affordance must not be mutated or reassigned.
    body = _readiness_fn()
    assert "s.name =" not in body
    assert "s.id =" not in body
    assert 'title="${escapeHtml(s.id)}"' in body


def test_section_header_is_sentence_case():
    body = _readiness_fn()
    assert 'class="text-xs text-slate-500 mb-1.5 font-semibold">Per-spoke readiness' in body
    assert "Per-spoke readiness" in body