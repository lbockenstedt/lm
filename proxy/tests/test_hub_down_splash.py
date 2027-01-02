"""The "hub unavailable" splash the edge proxy serves during hub restarts.

Regression guard for the reload gate: the splash must NOT carry a blind timer
reload (meta refresh, or a countdown that reloads whatever comes up). It polls
/status and reloads only after TWO consecutive OK responses — the same logic as
WebUI/update_handler.js _waitForHubReadyThenReload, so a hub restart never
reloads the browser into a still-starting or flapping process.
"""
import os
import sys

import pytest

pytest.importorskip("aiohttp")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import proxy_app  # noqa: E402


class _FakeReq:
    """Minimal stand-in: _hub_unavailable reads .method and .headers only."""

    def __init__(self, method="GET", accept="text/html"):
        self.method = method
        self.headers = {"Accept": accept} if accept else {}


def test_html_navigation_gets_health_gated_splash():
    resp = proxy_app._hub_unavailable(_FakeReq(), "Connection refused: boom")
    assert resp.status == 503
    assert resp.content_type == "text/html"
    body = resp.text
    # Every template placeholder is filled; none leak into the served page.
    for ph in ("__SECS__", "__POLL_MS__", "__MAXWAIT_MS__", "__DETAIL__"):
        assert ph not in body
    # The escaped technical detail is present.
    assert "Connection refused: boom" in body
    # NO blind timer reload: no meta refresh of any kind.
    assert "http-equiv" not in body.lower()
    # Health-gated reload: polls /status, requires TWO consecutive OK ticks,
    # and any non-ready tick breaks the streak (update_handler.js parity).
    assert "fetch('/status'" in body
    assert "readyStreak >= 2" in body
    assert "readyStreak = 0" in body
    # The poll cadence and fallback window are injected as literals.
    assert str(proxy_app._READY_POLL_MS) in body
    assert str(proxy_app._READY_MAX_WAIT_MS) in body


def test_detail_is_html_escaped():
    # The detail is client-influenced upstream error text: it must never land
    # in the page as live markup.
    resp = proxy_app._hub_unavailable(_FakeReq(), "<script>alert(1)</script>")
    body = resp.text
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_non_html_callers_get_plain_text_503():
    # API/XHR callers (no Accept: text/html) get the short text body, not the
    # styled page; both shapes carry Retry-After and no-store.
    resp = proxy_app._hub_unavailable(_FakeReq(accept="application/json"),
                                      "no route")
    assert resp.status == 503
    assert resp.text == "LabManager Hub is not accessible: no route"
    assert resp.headers["Retry-After"] == str(proxy_app._REFRESH_SECS)
    assert resp.headers["Cache-Control"] == "no-store"