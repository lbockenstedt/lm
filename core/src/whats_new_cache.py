"""Disk cache for the "What's New" popover (``GET /api/whats-new``).

The endpoint merges three sources: the bug store (in-memory, cheap), this
hub's recently-merged GitHub PRs (network) and the commits on its own checkout
(local git). ``whats_new_prs`` already keeps an in-memory TTL cache, but that
dies with the process — every hub restart (which follows every update) made
the next popover open pay the full GitHub round-trip again. This module
persists the merged payload to ``<state data_dir>/whats_new.json`` so the
route serves it instantly after a restart:

* ``load_cache`` / ``is_fresh`` — the route's instant path: a present, fresh
  file is returned verbatim, no GitHub, no git.
* ``save_cache`` — atomic write (tmp + ``os.replace``), fail-soft: a disk
  problem degrades to the old live path, it never breaks the popover.
* ``refresh_whats_new_cache`` — rebuild + persist, called after every
  successful LM update (``update_pipeline.perform_update``) so the cache
  reflects the new code immediately. Skips the write when the PR source
  failed (a GitHub outage must not freeze a degraded empty list for a full
  TTL — the in-memory negative cache keeps retrying instead).
* ``warm_cache`` — the boot-time twin: rebuilds only when the file is missing
  (first miss after a fresh install) or stale, covering the post-update
  restart where the in-process refresh task was cut short by the restart.

A leaf: stdlib only at module level (the builder is imported lazily inside
the coroutines — ``routes/setup_admin`` imports ``update_pipeline``, which
must not form a module-level import cycle back). MUST NOT import
``main``/``api``; the hub is passed in by the caller. Audience: Hub developers.
"""
from __future__ import annotations

# Standard library: JSON persistence, logging, OS paths, time.
import json
import logging
import os
import time

# Module logger.
logger = logging.getLogger(__name__)

# Cache file name under the hub's state data directory (``/var/lib/lm/state``
# in production, ``~/.local/share/lm/state`` as fallback — see
# ``state/manager.py``). Sits beside ``sessions.json`` / ``simulations_cache.json``.
CACHE_FILE_NAME = "whats_new.json"

# Freshness TTL for the persisted payload. Matches the GitHub PR source's
# in-memory TTL (``whats_new_prs._WHATS_NEW_REPO_CACHE_TTL``): source activity
# changes on a human timescale, and every successful update refreshes the file
# regardless, so an hour is plenty between forced refreshes.
CACHE_TTL_S = 3600.0


def cache_path(data_dir: str) -> str:
    """Absolute path of the cache file for a state ``data_dir``."""
    # Join (an empty data_dir yields a relative name; callers guard below).
    return os.path.join(data_dir or "", CACHE_FILE_NAME)


def load_cache(data_dir: str):
    """Read the persisted payload, or ``None`` when absent/unreadable/malformed.

    Returns ``{"features": [...], "cached_at": <epoch float>}``. Fail-soft:
    any I/O or JSON error logs a WARNING and returns ``None`` so the caller
    falls through to the live build — a corrupt cache file must never 500 the
    popover."""
    # Resolve the path; an empty data_dir means nothing to read.
    path = cache_path(data_dir)
    if not data_dir or not os.path.isfile(path):
        return None
    # Read + parse; any failure degrades to a miss.
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:  # noqa: BLE001
        logger.warning("whats-new cache: read failed (%s): %s", path, e)
        return None
    # Shape check: a dict with a features list and a numeric timestamp.
    if not isinstance(data, dict) or not isinstance(data.get("features"), list):
        return None
    ts = data.get("cached_at")
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        return None
    # Normalize to float for the freshness math.
    data["cached_at"] = float(ts)
    return data


def is_fresh(payload, now: float = None, ttl: float = CACHE_TTL_S) -> bool:
    """True when ``payload`` (a ``load_cache`` result) is younger than ``ttl``.
    ``None``/malformed payloads are never fresh. Pure; inject ``now`` in tests."""
    # No payload: not fresh.
    if not payload:
        return False
    # Default to the current time; tests pass a fixed one.
    if now is None:
        now = time.time()
    # Age within the TTL is fresh (a clock-skewed negative age counts as fresh
    # too — the file exists and is at worst just-written).
    age = now - float(payload.get("cached_at") or 0)
    return age < ttl


def save_cache(data_dir: str, features: list) -> bool:
    """Atomically persist ``features`` with a fresh ``cached_at`` stamp.

    Writes ``<path>.tmp`` then ``os.replace``s it over the target so a crash
    mid-write can never leave a half-written cache file (the reader would
    fail-soft to a miss either way, but a torn file would also lose the
    previous good copy). Fail-soft: returns ``False`` on any error (including
    an empty ``data_dir``) and never raises."""
    # An empty data_dir means no writable location; refuse.
    if not data_dir:
        return False
    # Target and its temporary sibling.
    path = cache_path(data_dir)
    tmp = path + ".tmp"
    # The payload shape the reader expects.
    payload = {"features": features or [], "cached_at": time.time()}
    try:
        # Ensure the directory exists (a fresh state dir may not).
        os.makedirs(data_dir, exist_ok=True)
        # Write the temp file, then atomically move it into place.
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, path)
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("whats-new cache: write failed (%s): %s", path, e)
        # Clean up a half-written temp file; best-effort.
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:  # noqa: BLE001
            pass
        return False


async def refresh_whats_new_cache(hub) -> bool:
    """Rebuild the What's New payload from the live sources and persist it.

    Called after every successful LM update (``update_pipeline.perform_update``)
    and by ``warm_cache`` at boot. The builder is imported LAZILY:
    ``routes/setup_admin`` imports ``update_pipeline`` at module level, so a
    module-level import of the builder here would close an import cycle.

    Returns ``True`` when the file was (re)written. A failed PR source means
    ``False`` with the previous file left untouched — degrading the cache to a
    GitHub-outage empty list for a full TTL is worse than serving the older
    copy (the in-memory negative cache already retries the source quickly).
    Never raises."""
    try:
        # Lazy import: breaks the setup_admin <-> update_pipeline cycle.
        from routes.setup_admin import build_whats_new_payload
        # Build the merged payload; pr_ok flags a degraded PR source.
        payload, pr_ok = await build_whats_new_payload(hub)
        # A degraded build must not overwrite a good cache file.
        if not pr_ok:
            logger.info("whats-new cache: refresh skipped — PR source unavailable")
            return False
        # Persist under the hub's state data directory.
        data_dir = getattr(getattr(hub, "state", None), "data_dir", "") or ""
        return save_cache(data_dir, payload.get("features") or [])
    except Exception as e:  # noqa: BLE001
        logger.warning("whats-new cache: refresh failed: %s", e)
        return False


async def warm_cache(hub) -> bool:
    """Boot-time warm-up: rebuild the disk cache only when it is missing
    (first miss — fresh install) or stale. A fresh file returns ``True``
    without touching the network. Never raises."""
    # Resolve the state data directory.
    data_dir = getattr(getattr(hub, "state", None), "data_dir", "") or ""
    # A fresh file is already warm.
    cached = load_cache(data_dir)
    if cached is not None and is_fresh(cached):
        return True
    # Missing or stale: rebuild it now.
    return await refresh_whats_new_cache(hub)