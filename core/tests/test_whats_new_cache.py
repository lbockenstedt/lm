"""Unit tests for the "What's New" disk cache (``whats_new_cache.py``).

``GET /api/whats-new`` persists its merged payload to
``<data_dir>/whats_new.json`` and serves it instantly while fresh, so page
loads never re-read GitHub + git and a hub restart (every update) no longer
forces a cold GitHub round-trip. These lock in:

* save/load round-trip + the atomic write leaving no ``.tmp`` behind;
* fail-soft reads: missing / corrupt / wrong-shape files degrade to a MISS
  (``None``), never an exception — a bad cache file can't 500 the popover;
* the freshness boundary (``is_fresh``);
* ``refresh_whats_new_cache`` rebuilding from the live sources with a fake
  hub (monkeypatched PR/commit sources — no real network, no real git), and
  REFUSING to overwrite a good file when the PR source failed (a GitHub
  outage must not freeze an outage-empty list for a full TTL);
* ``warm_cache`` skipping the network while the file is fresh and rebuilding
  on first miss;
* ``whats_new_prs.pr_source_failed`` distinguishing a negative-cache (failed)
  fetch from a genuine "no recent PRs".
"""
import asyncio
import json
import time

import pytest

import whats_new_cache as wnc
import whats_new_prs as wn


# ── save / load ──────────────────────────────────────────────────────────────

FEATURES = [
    {"id": "pr-968", "summary": "Improve DNS query names display", "type": "feature",
     "fixed_at": 999_000_000.0, "issue_url": "http://x/968"},
    {"id": "commit-abcdef12", "summary": "fix thing", "type": "bug",
     "fixed_at": 999_000_001.0, "issue_url": ""},
]


def test_save_load_roundtrip(tmp_path):
    assert wnc.save_cache(str(tmp_path), FEATURES) is True
    data = wnc.load_cache(str(tmp_path))
    assert data is not None
    assert data["features"] == FEATURES
    assert isinstance(data["cached_at"], float)
    # The file really is JSON under the documented name.
    raw = json.loads((tmp_path / "whats_new.json").read_text())
    assert raw["features"] == FEATURES


def test_load_missing_file_returns_none(tmp_path):
    assert wnc.load_cache(str(tmp_path)) is None


def test_load_empty_data_dir_returns_none():
    assert wnc.load_cache("") is None


def test_load_corrupt_json_returns_none(tmp_path):
    (tmp_path / "whats_new.json").write_text("{not json at all")
    assert wnc.load_cache(str(tmp_path)) is None


@pytest.mark.parametrize("payload", [
    {"features": "not-a-list", "cached_at": time.time()},   # wrong features type
    {"cached_at": time.time()},                              # no features key
    {"features": [], "cached_at": "yesterday"},              # non-numeric ts
    [],                                                       # not a dict
])
def test_load_wrong_shape_returns_none(tmp_path, payload):
    (tmp_path / "whats_new.json").write_text(json.dumps(payload))
    assert wnc.load_cache(str(tmp_path)) is None


def test_save_is_atomic_no_tmp_left_behind(tmp_path):
    wnc.save_cache(str(tmp_path), FEATURES)
    assert not (tmp_path / "whats_new.json.tmp").exists()
    # A second save replaces the first cleanly.
    wnc.save_cache(str(tmp_path), [])
    data = wnc.load_cache(str(tmp_path))
    assert data["features"] == []


def test_save_empty_data_dir_returns_false():
    assert wnc.save_cache("", FEATURES) is False


# ── is_fresh ─────────────────────────────────────────────────────────────────

def test_is_fresh_boundary():
    payload = {"features": [], "cached_at": 1_000_000.0}
    assert wnc.is_fresh(payload, now=1_000_000.0 + wnc.CACHE_TTL_S - 1) is True
    assert wnc.is_fresh(payload, now=1_000_000.0 + wnc.CACHE_TTL_S + 1) is False
    assert wnc.is_fresh(None) is False
    assert wnc.is_fresh({}) is False


# ── fake hub + monkeypatched sources (no network, no real git) ──────────────

def _fake_hub(tmp_path, reports=None):
    """Minimal hub stand-in: state.data_dir, state.system_state and the
    bug-store read the builder needs."""
    class _State:
        pass

    class _Hub:
        pass

    hub = _Hub()
    hub.state = _State()
    hub.state.data_dir = str(tmp_path)
    hub.state.system_state = {"global_config": {}}
    hub._list_bug_reports = lambda: reports or []
    return hub


@pytest.fixture(autouse=True)
def _clear_pr_cache():
    wn._CACHE.clear()
    yield
    wn._CACHE.clear()


def _quiet_sources(monkeypatch, prs=None):
    """Neutralize the two live sources in routes.setup_admin: the GitHub PR
    fetch (returns ``prs``) and the git-log commit read (returns [])."""
    import routes.setup_admin as sa

    async def fake_fetch(owner, repo, within_days=14, client=None):
        return prs or []

    monkeypatch.setattr(sa, "fetch_recent_merged_prs", fake_fetch)
    monkeypatch.setattr(sa, "recent_commit_items", lambda *a, **k: [])
    return sa


def test_refresh_writes_cache_from_live_sources(tmp_path, monkeypatch):
    _quiet_sources(monkeypatch)
    hub = _fake_hub(tmp_path, reports=[
        {"id": "b1", "type": "feature", "status": "fixed",
         "summary": "Curated fix", "fixed_at": time.time()},
    ])
    assert asyncio.run(wnc.refresh_whats_new_cache(hub)) is True
    data = wnc.load_cache(str(tmp_path))
    assert data is not None
    assert [f["id"] for f in data["features"]] == ["b1"]


def test_refresh_refuses_to_overwrite_when_pr_source_fails(tmp_path, monkeypatch):
    # A good cache file already exists (written before the outage).
    wnc.save_cache(str(tmp_path), FEATURES)
    before = wnc.load_cache(str(tmp_path))

    import routes.setup_admin as sa

    async def raising_fetch(owner, repo, within_days=14, client=None):
        raise ConnectionError("github unreachable")

    monkeypatch.setattr(sa, "fetch_recent_merged_prs", raising_fetch)
    monkeypatch.setattr(sa, "recent_commit_items", lambda *a, **k: [])
    hub = _fake_hub(tmp_path)
    # Refresh reports failure and the previous good file is untouched.
    assert asyncio.run(wnc.refresh_whats_new_cache(hub)) is False
    after = wnc.load_cache(str(tmp_path))
    assert after["features"] == before["features"]


def test_refresh_negative_cached_pr_source_counts_as_failure(tmp_path, monkeypatch):
    """A fetch that failed earlier left the repo in the NEGATIVE cache: even a
    'successful' re-build must not persist (pr_source_failed is True)."""
    _quiet_sources(monkeypatch)
    # Simulate the negative-cache entry a failed fetch leaves behind, for the
    # DEFAULT repo the fake hub resolves (global_config is empty).
    wn._CACHE[("lbockenstedt", "lm", 14)] = (
        time.time(), [], wn._WHATS_NEW_NEGATIVE_CACHE_TTL)
    hub = _fake_hub(tmp_path)
    assert asyncio.run(wnc.refresh_whats_new_cache(hub)) is False
    assert wnc.load_cache(str(tmp_path)) is None


def test_warm_cache_skips_network_while_fresh(tmp_path, monkeypatch):
    wnc.save_cache(str(tmp_path), FEATURES)
    import routes.setup_admin as sa

    def _boom(*a, **k):
        raise AssertionError("builder must not run while the cache is fresh")

    monkeypatch.setattr(sa, "build_whats_new_payload", _boom)
    hub = _fake_hub(tmp_path)
    assert asyncio.run(wnc.warm_cache(hub)) is True


def test_warm_cache_rebuilds_on_first_miss(tmp_path, monkeypatch):
    _quiet_sources(monkeypatch)
    hub = _fake_hub(tmp_path)
    assert wnc.load_cache(str(tmp_path)) is None  # first miss
    assert asyncio.run(wnc.warm_cache(hub)) is True
    assert wnc.load_cache(str(tmp_path)) is not None


def test_warm_cache_rebuilds_when_stale(tmp_path, monkeypatch):
    from pathlib import Path

    _quiet_sources(monkeypatch)
    # Backdate the file past the TTL.
    wnc.save_cache(str(tmp_path), [{"id": "old"}])
    path = Path(wnc.cache_path(str(tmp_path)))
    payload = json.loads(path.read_text())
    payload["cached_at"] = time.time() - wnc.CACHE_TTL_S - 60
    path.write_text(json.dumps(payload))
    hub = _fake_hub(tmp_path)
    assert asyncio.run(wnc.warm_cache(hub)) is True
    data = wnc.load_cache(str(tmp_path))
    assert [f["id"] for f in data["features"]] == []  # rebuilt, not the old copy


# ── whats_new_prs.pr_source_failed ──────────────────────────────────────────

def test_pr_source_failed_false_when_never_fetched():
    assert wn.pr_source_failed("o", "never", 14) is False


def test_pr_source_failed_true_after_negative_cache():
    now = time.time()

    class FakeResp:
        status_code = 500

        def json(self):
            return {"message": "server error"}

    class FakeClient:
        async def get(self, url, params=None, headers=None):
            return FakeResp()

    asyncio.run(wn.fetch_recent_merged_prs("o", "outage", within_days=14, client=FakeClient()))
    assert wn.pr_source_failed("o", "outage", 14) is True


def test_pr_source_failed_false_after_successful_fetch():
    now = time.time()
    from datetime import datetime, timezone

    class FakeResp:
        status_code = 200

        def json(self):
            return [{"number": 1, "title": "feat: x", "html_url": "http://x/1",
                     "merged_at": datetime.fromtimestamp(now - 3600, tz=timezone.utc)
                     .strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "updated_at": datetime.fromtimestamp(now - 3600, tz=timezone.utc)
                     .strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "head": {"ref": "feat/x"}}]

    class FakeClient:
        async def get(self, url, params=None, headers=None):
            return FakeResp()

    asyncio.run(wn.fetch_recent_merged_prs("o", "healthy", within_days=14, client=FakeClient()))
    assert wn.pr_source_failed("o", "healthy", 14) is False