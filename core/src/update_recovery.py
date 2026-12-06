"""Hub / spoke / agent update-recovery helpers.

Gives every update path a pre-swap code snapshot, a post-restart health gate,
and a bad-version / bad-commit registry so a broken update can be rolled back
instead of leaving the component dark:

- **Hub auto path** — ``Hub.perform_update`` (``main.py``) snapshots the code
  before a ``git pull``/tarball swap, writes a "pending update" manifest, then
  hands off to the root-run ``lm-update-restart`` helper (installed by
  ``install_all.sh``) which restarts the hub, polls ``/status``, and restores
  the snapshot if the new version won't boot.
- **Hub manual path** — ``install_all.sh`` snapshots before its destructive
  ``rm -rf core WebUI`` and, on the 60s ``/status`` poll failure, restores the
  snapshot inline (it already runs as root with the hub stopped).
- **Spoke / agent path** — ``BaseControlPlane._snapshot_and_prepare_restart``
  (cs + pxmx spokes) and ``ProxmoxAgent._apply_update`` (standalone pxmx agent)
  snapshot before their git-pull / file-copy swap, write a pending manifest,
  and hand off to the root-run ``lm-component-update-restart`` watchdog which
  checks a ``healthy`` marker + ``systemctl`` state and rolls back if the new
  code won't boot. Spokes track bad **commit SHAs** (their update message
  carries no version); the hub tracks bad **versions**.

All recovery state lives under a component-specific state dir (the hub's
``/var/lib/lm/state``, a spoke's ``/var/lib/lm/<spoke_id>/``, the agent's
``/var/lib/pxmx/update-state`` in prod) so it survives code swaps and is
writable by the component process and readable/writable by the root helper.
The bash helpers re-implement the trivial JSON read/write with ``jq`` against
these SAME paths and formats — keep them in sync if you change anything here.
Pass ``state_dir=`` to any function to target a non-hub component; the CLI
takes ``--state-dir``.

Python 3.9/3.11 note: prod runs 3.11, the dev machine runs 3.9, so this module
uses ``Optional[X]``/``Set``/``Dict``/``List`` (not ``X | None`` / ``set[X]``)
— PEP 604 container syntax is 3.10+ and would break the dev ``py_compile``
check. This module is **vendored verbatim** into the standalone pxmx agent
(``pxmx/agent/src/update_recovery.py``) which has no lm-core dependency — keep
the two copies in sync.
"""
# Stdlib only: CLI parsing, timestamps, JSON state, files, subprocess, logging.
import argparse
import datetime
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set

# Module logger.
logger = logging.getLogger("UpdateRecovery")

# Canonical LM log format (matches logging_setup.DEFAULT_FORMAT). This module
# is stdlib-only by design (it runs during update recovery, before/around the
# venv is usable), so the format is inlined rather than imported. The CLI
# ``main()`` calls ``_configure_cli_logging()`` once so the snapshot/rollback/
# clearpending/prune/markbad operations are actually emitted — without it the
# ``UpdateRecovery`` logger has no handler and every ``logger.info(...)`` was
# silently dropped by the root logger's lastResort handler (WARNING+ only),
# which is why "the recovery log never logged anything". A best-effort
# ``FileHandler`` to /var/log/lm/recovery.log gives the operator a single
# dedicated recovery trail (the root-run watchdog otherwise redirects the
# Python CLI's stdout/stderr to /dev/null for clearpending/prune); stderr is
# also kept so a manual ``python3 update_recovery.py ...`` invocation shows
# output regardless of the watchdog redirect.
_LOG_FMT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
_LOG_DATEFMT = '%Y-%m-%d %H:%M:%S'
_RECOVERY_LOG_FILE = '/var/log/lm/recovery.log'


def _configure_cli_logging() -> None:
    """Configure the ``UpdateRecovery`` logger for a CLI run (stdlib-only)."""
    # Default INFO; a valid LOG_LEVEL env value overrides it.
    level = logging.INFO
    _raw = (os.environ.get("LOG_LEVEL") or "").strip().upper()
    _resolved = getattr(logging, _raw, None) if _raw else None
    if isinstance(_resolved, int):
        level = _resolved
    # Always log to stderr; add the recovery log file when it can be created.
    handlers: list = [logging.StreamHandler()]
    try:
        os.makedirs(os.path.dirname(_RECOVERY_LOG_FILE) or ".", exist_ok=True)
        handlers.append(logging.FileHandler(_RECOVERY_LOG_FILE))
    except Exception:  # noqa: BLE001 — non-root / missing dir → stderr only
        pass
    # Replace any existing root handlers.
    logging.basicConfig(level=level, format=_LOG_FMT, datefmt=_LOG_DATEFMT,
                        handlers=handlers, force=True)


# ── Paths / tunables ───────────────────────────────────────────────────────
# Default to the hub prod state dir; spokes/agents pass state_dir= explicitly
# (and the CLI passes --state-dir). Allow an override for tests / non-standard
# installs via LM_STATE_DIR.
# State dir: env override, else the hub default.
STATE_DIR = os.environ.get("LM_STATE_DIR", "/var/lib/lm/state")

# Default trees a HUB code update swaps and the only ones that can break its
# boot. Spokes pass tree_list=["src"]; the agent passes its code dirs. Each
# entry is a path relative to the component root; the backup preserves it under
# its basename (core/src→src, WebUI→WebUI, dns→dns) so the bash helpers that
# check ``$bdir/src`` keep working.
# Trees a hub update snapshots.
DEFAULT_TREE_LIST: List[str] = ["core/src", "WebUI"]

# How long the root helper waits for the new version to reach /status 200 (hub)
# or the healthy marker to appear (spoke/agent), and how long it then waits for
# the rolled-back version to come back. Mirrors the 60s readiness poll
# install_all.sh already uses.
# Health and rollback timeouts in seconds.
HEALTH_TIMEOUT = 60
ROLLBACK_TIMEOUT = 30
# Pre-swap snapshots retained on disk (newer ones win; oldest pruned).
# Number of snapshots kept.
KEEP_BACKUPS = 3


def _state_dir(state_dir: Optional[str]) -> str:
    """Resolve the state dir, falling back to the module default."""
    # Explicit dir, else the module default.
    return state_dir if state_dir is not None else STATE_DIR


def _backup_root(state_dir: Optional[str] = None) -> str:
    """Return the snapshot root directory under the state dir."""
    # <state>/update-backup.
    return os.path.join(_state_dir(state_dir), "update-backup")


def _pending_path(state_dir: Optional[str] = None) -> str:
    """Return the pending-update manifest path under the state dir."""
    # <state>/pending_update.json.
    return os.path.join(_state_dir(state_dir), "pending_update.json")


def _bad_versions_path(state_dir: Optional[str] = None) -> str:
    """Return the bad-versions registry path under the state dir."""
    # <state>/bad_versions.json.
    return os.path.join(_state_dir(state_dir), "bad_versions.json")


def _bad_commits_path(state_dir: Optional[str] = None) -> str:
    """Return the bad-commits registry path under the state dir."""
    # <state>/bad_commits.json.
    return os.path.join(_state_dir(state_dir), "bad_commits.json")


def _failed_path(state_dir: Optional[str] = None) -> str:
    """Return the update-failed marker path under the state dir."""
    # <state>/update_failed.json.
    return os.path.join(_state_dir(state_dir), "update_failed.json")


# Module-level path constants for the default (hub) state dir — kept for
# backward compat with any external importer and for the CLI's default chown.
# Default hub paths.
BACKUP_ROOT = _backup_root()
PENDING_PATH = _pending_path()
BAD_VERSIONS_PATH = _bad_versions_path()
BAD_COMMITS_PATH = _bad_commits_path()
FAILED_PATH = _failed_path()


def _tree_basename(tree: str) -> str:
    """Backup subdir name for a tree path = its final segment (core/src→src)."""
    # Last path segment, with slashes normalised.
    return os.path.basename(tree.rstrip("/").replace("\\", "/"))


# ── Version comparison ─────────────────────────────────────────────────────
def _ver_tuple(v: str):
    """Parse a dotted version string into a tuple of ints for comparison.

    Matches perform_update's own ``_ver`` helper. Non-numeric versions fall
    back to (0, 0, 0) so a malformed VERSION file never crashes the registry.
    """
    # Ints split on dots; anything unparseable is (0, 0, 0).
    try:
        return tuple(int(x) for x in (v or "").strip().split("."))
    except Exception:
        return (0, 0, 0)


# ── Pre-swap snapshot ─────────────────────────────────────────────────────
def _ignore_special(directory: str, names) -> list:
    """shutil.copytree ignore hook: skip non-regular, non-symlink, non-dir
    entries (FIFOs / sockets / device files) that would make ``copytree``
    raise. Broken symlinks are preserved (``symlinks=True`` copies the link,
    it does not follow it, so a dead target is not a failure).
    """
    # Skip anything that is not a link, directory, or regular file.
    skip: list = []
    for n in names:
        p = os.path.join(directory, n)
        if os.path.islink(p) or os.path.isdir(p) or os.path.isfile(p):
            continue
        skip.append(n)
    # Names to skip.
    return skip


def snapshot_code(hub_root: str, ts: str,
                  tree_list: Optional[List[str]] = None,
                  state_dir: Optional[str] = None) -> str:
    """Copy each tree in ``tree_list`` into ``<state_dir>/update-backup/<ts>/``.

    ``tree_list`` entries are paths relative to ``hub_root`` (the component
    root); each is copied under its basename (``core/src``→``src``,
    ``WebUI``→``WebUI``, ``dns``→``dns``) so the bash helpers that check
    ``$bdir/src`` keep working. Defaults to the hub's ``core/src`` + ``WebUI``.
    ``state_dir`` defaults to the hub state dir; spokes/agents pass their own.

    Returns the backup directory (absolute). The caller stamps ``ts`` (the
    component process may use the wall clock; workflow scripts must pass one in).

    Best-effort per tree: a ``copytree`` failure on one tree (a broken symlink
    the old default followed, a socket/fifo in ``core/src``, a permissions
    oddity) is logged but does NOT raise — a partial snapshot still gives the
    rollback path whatever it could capture, and the install/update continues
    instead of aborting.
    """
    # Trees to copy, and the backup root.
    trees = tree_list if tree_list is not None else DEFAULT_TREE_LIST
    broot = _backup_root(state_dir)
    os.makedirs(broot, exist_ok=True)
    # Backup dir for this timestamp.
    backup_dir = os.path.join(broot, str(ts))
    # If a same-timestamp dir already exists (fast double-update), reuse it.
    os.makedirs(backup_dir, exist_ok=True)
    # Copy each existing tree under its basename.
    for tree in trees:
        src = os.path.join(hub_root, tree)
        if not os.path.isdir(src):
            continue
        name = _tree_basename(tree)
        # symlinks=True preserves links as-is (no follow → a broken link in the
        # existing tree is not a fatal FileNotFoundError); _ignore_special
        # drops special files copytree can't copy.
        # Copy it; a failure is logged and the next tree is tried.
        try:
            shutil.copytree(src, os.path.join(backup_dir, name),
                            dirs_exist_ok=True, symlinks=True,
                            ignore=_ignore_special)
        except Exception as e:  # pragma: no cover - disk/fs errors only
            logger.warning("snapshot: copytree %s failed: %s", tree, e)
    # Log and return the backup dir.
    logger.info("update snapshot saved to %s", backup_dir)
    return backup_dir


def prune_backups(keep: int = KEEP_BACKUPS,
                  state_dir: Optional[str] = None) -> int:
    """Delete oldest backups beyond ``keep`` (by directory mtime). Returns the
    number removed. Best-effort: never raises."""
    # Best-effort: failures log and return 0.
    try:
        # No backup root: nothing to prune.
        broot = _backup_root(state_dir)
        if not os.path.isdir(broot):
            return 0
        # Backup dirs, newest first.
        entries = [
            os.path.join(broot, d)
            for d in os.listdir(broot)
            if os.path.isdir(os.path.join(broot, d))
        ]
        entries.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        # Remove everything past the newest keep.
        removed = 0
        for stale in entries[keep:]:
            shutil.rmtree(stale, ignore_errors=True)
            removed += 1
        return removed
    # Log the failure.
    except Exception as e:  # pragma: no cover - disk/fs errors only
        logger.warning("prune_backups failed: %s", e)
        return 0


# ── Pending-update manifest ────────────────────────────────────────────────
def write_pending(backup_dir: str, from_version: str, to_version: str, ts: str,
                  state_dir: Optional[str] = None,
                  extra: Optional[Dict[str, Any]] = None) -> None:
    """Record the in-flight update so the root helper knows what to roll back.

    Present only between "snapshot taken" and "health verified / rolled back".
    The helper reads ``backup_dir`` + ``to_version`` + ``from_version`` here.
    ``extra`` carries spoke/agent-specific fields (``from_commit``,
    ``to_commit``, ``service_unit``, ``deadline``) alongside the common ones.
    """
    # Make sure the state dir exists.
    sd = _state_dir(state_dir)
    os.makedirs(sd, exist_ok=True)
    # Common fields plus any extras.
    payload: Dict[str, Any] = {
        "backup_dir": backup_dir,
        "from_version": from_version,
        "to_version": to_version,
        "ts": ts,
    }
    if extra:
        payload.update(extra)
    # Write the manifest and log it.
    with open(_pending_path(state_dir), "w") as f:
        json.dump(payload, f)
    logger.info("pending update manifest written: %s -> %s", from_version, to_version)


def read_pending(state_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Return the pending-update manifest, or None if none/invalid."""
    # Read and parse; missing is None, other errors log and give None.
    try:
        with open(_pending_path(state_dir)) as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except Exception as e:
        logger.warning("read_pending failed: %s", e)
        return None


def clear_pending(state_dir: Optional[str] = None) -> None:
    """Remove the pending manifest (success or rollback complete). Best-effort."""
    # Remove the file if present; errors only log.
    try:
        p = _pending_path(state_dir)
        if os.path.exists(p):
            os.remove(p)
    except Exception as e:  # pragma: no cover
        logger.warning("clear_pending failed: %s", e)


# ── Bad-version registry ──────────────────────────────────────────────────
def read_bad_versions(state_dir: Optional[str] = None) -> Set[str]:
    """Versions that failed to boot and were rolled back. The auto loop skips
    re-pulling any version in this set (until a newer remote version clears it)."""
    # Read the versions list; failures give an empty set.
    try:
        with open(_bad_versions_path(state_dir)) as f:
            data = json.load(f)
        return set(data.get("versions", []))
    except FileNotFoundError:
        return set()
    except Exception as e:
        logger.warning("read_bad_versions failed: %s", e)
        return set()


def _write_bad_versions(versions: Set[str],
                        state_dir: Optional[str] = None) -> None:
    """Write the bad-versions set to its JSON registry (sorted)."""
    # Make sure the state dir exists, then write the sorted list.
    os.makedirs(_state_dir(state_dir), exist_ok=True)
    with open(_bad_versions_path(state_dir), "w") as f:
        json.dump({"versions": sorted(versions)}, f, indent=2)


def add_bad_version(version: str, state_dir: Optional[str] = None) -> None:
    """Mark a version bad (it was rolled back after failing to boot)."""
    # Add a new non-empty version, save, and warn.
    versions = read_bad_versions(state_dir)
    if version and version not in versions:
        versions.add(version)
        _write_bad_versions(versions, state_dir)
        logger.warning("marked version %s bad (failed to boot, rolled back)", version)


def is_version_bad(version: str, state_dir: Optional[str] = None) -> bool:
    """Return True if version is in the bad-versions registry."""
    # Membership in the registry.
    return version in read_bad_versions(state_dir)


def clear_bad_versions_older_than(threshold: str,
                                  state_dir: Optional[str] = None) -> int:
    """Drop bad-version entries older than ``threshold`` — called when a newer
    remote version appears, so stale "don't pull 1.0.9" entries clear once the
    hub is moving forward to 1.0.10. Commit IDs are never ordered as versions.
    Returns the number removed."""
    # Keep entries that are full-lowercase SHA IDs (40 or 64 hex chars) or
    # versions at or above the threshold.
    thresh = _ver_tuple(threshold)
    versions = read_bad_versions(state_dir)
    keep = {v for v in versions
            if (isinstance(v, str) and re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', v))
            or _ver_tuple(v) >= thresh}
    # Save and log if anything was removed.
    removed = len(versions) - len(keep)
    if removed:
        _write_bad_versions(keep, state_dir)
        logger.info("cleared %d stale bad-version entries older than %s", removed, threshold)
    return removed


# ── Bad-commit registry (spokes / agent track commit SHAs, not versions) ───
def read_bad_commits(state_dir: Optional[str] = None) -> Set[str]:
    """Commit SHAs that failed to boot and were rolled back. A spoke/agent
    update path skips re-pulling any commit in this set."""
    # Read the commits list; failures give an empty set.
    try:
        with open(_bad_commits_path(state_dir)) as f:
            data = json.load(f)
        return set(data.get("commits", []))
    except FileNotFoundError:
        return set()
    except Exception as e:
        logger.warning("read_bad_commits failed: %s", e)
        return set()


def _write_bad_commits(commits: Set[str],
                       state_dir: Optional[str] = None) -> None:
    """Write the bad-commits set to its JSON registry (sorted)."""
    # Make sure the state dir exists, then write the sorted list.
    os.makedirs(_state_dir(state_dir), exist_ok=True)
    with open(_bad_commits_path(state_dir), "w") as f:
        json.dump({"commits": sorted(commits)}, f, indent=2)


def add_bad_commit(commit: str, state_dir: Optional[str] = None) -> None:
    """Mark a commit SHA bad (it was rolled back after failing to boot)."""
    # Add a new non-empty commit, save, and warn.
    commits = read_bad_commits(state_dir)
    if commit and commit not in commits:
        commits.add(commit)
        _write_bad_commits(commits, state_dir)
        logger.warning("marked commit %s bad (failed to boot, rolled back)", commit)


def is_bad_commit(commit: str, state_dir: Optional[str] = None) -> bool:
    """Return True if commit is in the bad-commits registry."""
    # Membership in the registry.
    return commit in read_bad_commits(state_dir)


# ── Double-failure marker ─────────────────────────────────────────────────
def write_update_failed(to_version: str, backup_dir: str, reason: str,
                        state_dir: Optional[str] = None) -> None:
    """Last-resort marker: the new version failed AND the rollback also failed
    to boot. Carries the bad version + backup location so an operator can
    recover manually (the backup is preserved on disk)."""
    # Make sure the state dir exists, then write the marker.
    os.makedirs(_state_dir(state_dir), exist_ok=True)
    with open(_failed_path(state_dir), "w") as f:
        json.dump(
            {"to_version": to_version, "backup_dir": backup_dir, "reason": reason},
            f,
            indent=2,
        )
    # Log at error level.
    logger.error("update FAILED and rollback also failed: %s (backup at %s)", to_version, backup_dir)


def read_update_failed(state_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The double-failure marker written by ``write_update_failed``, or None.

    Its presence means an update failed AND the rollback also failed to boot —
    the hub is running whatever survived and will NOT self-heal. This is the
    single most important thing to surface in the UI: without it the footer dot
    reads a stuck hub as merely "update available", indistinguishable from a
    routine pending update.
    """
    # Read a non-empty marker; read errors are logged at debug.
    try:
        p = _failed_path(state_dir)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            with open(p) as f:
                d = json.load(f)
            return d if isinstance(d, dict) else None
    except (OSError, json.JSONDecodeError) as e:
        logger.debug("read_update_failed: %s", e)
    # No marker.
    return None


def update_health_summary(state_dir: Optional[str] = None) -> Dict[str, Any]:
    """Recovery-state snapshot for /status. Never raises.

    ``failed``   — the double-failure marker is present (hard fault, manual fix).
    ``bad_versions`` — versions rolled back after a failed boot; the auto loop
                   SKIPS re-pulling these, so a version listed here is why an
                   update "does nothing" every time it is clicked.
    ``pending``  — an update is mid-flight (snapshot taken, not yet confirmed).
                   Present for a long time = the restart never completed.
    """
    # Defaults.
    out: Dict[str, Any] = {"failed": False, "failed_detail": None,
                           "bad_versions": [], "pending": None}
    # Each part is read independently; a failure leaves its default.
    try:
        f = read_update_failed(state_dir)
        if f:
            out["failed"] = True
            out["failed_detail"] = f
    except Exception:  # noqa: BLE001
        pass
    try:
        out["bad_versions"] = sorted(read_bad_versions(state_dir))
    except Exception:  # noqa: BLE001
        pass
    try:
        out["pending"] = read_pending(state_dir)
    except Exception:  # noqa: BLE001
        pass
    return out


# ── Snapshot restore (rollback) ────────────────────────────────────────────
def restore_snapshot(backup_dir: str, hub_root: str,
                     tree_list: Optional[List[str]] = None,
                     chown_user: Optional[str] = None) -> bool:
    """Restore a pre-swap snapshot back into the component root.

    Each tree in ``tree_list`` (default ``core/src`` + ``WebUI``) is restored
    from its basename subdir in ``backup_dir`` (``src``, ``WebUI``, …) into
    ``hub_root/<tree>``. The FIRST tree is the required one — if its backup
    subdir is absent the function returns False (no usable snapshot), matching
    the hub's ``src``-required semantics. The remaining trees are best-effort
    (a partial restore of an optional tree is logged, not fatal). Returns True
    if the required tree restored. ``chown_user`` recursively re-owns the
    restored trees to ``user:user`` (None = skip)."""
    # Trees to restore; no backup dir means nothing to do.
    trees = tree_list if tree_list is not None else DEFAULT_TREE_LIST
    if not backup_dir:
        return False
    # Backup subdir names.
    names = [_tree_basename(t) for t in trees]
    # The first tree is the required one (hub: src; spoke: src; agent: code dir).
    if not os.path.isdir(os.path.join(backup_dir, names[0])):
        return False
    # Whether the required (first) tree was restored.
    ok = False
    # Restore each tree present in the backup.
    for i, (tree, name) in enumerate(zip(trees, names)):
        src_backup = os.path.join(backup_dir, name)
        if not os.path.isdir(src_backup):
            continue
        # Destination in the component root.
        dst = os.path.join(hub_root, tree)
        # Wipe the failed-code tree before restoring (matches ``rm -rf`` in bash).
        shutil.rmtree(dst, ignore_errors=True)
        # Copy back; a failure is logged.
        try:
            shutil.copytree(src_backup, dst, dirs_exist_ok=True)
            if i == 0:
                ok = True
        except Exception as e:  # best-effort per tree
            logger.warning("restore %s failed: %s", tree, e)
        # Optionally fix ownership.
        if chown_user:
            _chown_tree(dst, chown_user)
    # Log and return.
    if ok:
        logger.info("snapshot restored from %s", backup_dir)
    else:
        logger.error("required snapshot tree could not be restored from %s", backup_dir)
    return ok


def _chown_tree(path: str, user: str) -> None:
    """Recursively ``chown -R user:user`` (best-effort, mirrors the bash
    ``2>/dev/null || true`` semantics)."""
    # Run chown -R; failures only log.
    try:
        subprocess.run(
            ["chown", "-R", "{0}:{0}".format(user), path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
    except Exception as e:  # pragma: no cover - chown missing / denied
        logger.warning("chown %s to %s failed: %s", path, user, e)


# ── CLI entrypoint ─────────────────────────────────────────────────────────
# Single source of truth for the on-disk recovery state machine. The bash
# blocks that previously re-implemented these JSON writes / cp / prune in jq
# (install_all.sh recovery_* helpers and the /usr/local/bin/lm-update-restart
# heredoc) now shell out here. State paths/formats are defined ABOVE in this
# module; the CLI only wires arguments to those functions. All subcommands are
# best-effort and exit 0 on success; ``rollback`` always exits 0 and reports
# success/failure in its JSON payload so callers under ``set -e`` can parse it.
#
# ``--state-dir`` targets a non-hub component (spoke / agent); ``--tree``
# (repeatable) overrides the default snapshot/rollback tree list.
#
# Usage:
#   python3 update_recovery.py snapshot   --hub-root R --from-version F --to-version T [--ts TS] [--tree T]... [--state-dir D] [--chown-user U]
#   python3 update_recovery.py rollback   --hub-root R --backup-dir D [--tree T]... [--state-dir D] [--chown-user U]
#   python3 update_recovery.py markbad    VERSION [--state-dir D] [--chown-user U]
#   python3 update_recovery.py markbadcommit SHA [--state-dir D] [--chown-user U]
#   python3 update_recovery.py clearpending [--state-dir D]
#   python3 update_recovery.py writefailed --to-version V --backup-dir D --reason R [--state-dir D] [--chown-user U]
#   python3 update_recovery.py prune      [--keep N] [--state-dir D]
def _cli_snapshot(args) -> int:
    """CLI snapshot: copy the trees, write the pending manifest, and print the backup dir."""
    # Timestamp from the args, else now.
    ts = args.ts or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    # Snapshot; failure prints nothing and returns 1.
    try:
        bdir = snapshot_code(args.hub_root, ts,
                             tree_list=args.tree or None,
                             state_dir=args.state_dir)
    except Exception as e:
        logger.warning("snapshot_code failed: %s", e)
        print("", end="")
        return 1
    # Write the pending manifest.
    write_pending(bdir, args.from_version, args.to_version, ts,
                  state_dir=args.state_dir)
    # Optionally fix ownership of the state dir.
    if args.chown_user:
        _chown_tree(_state_dir(args.state_dir), args.chown_user)
    # Print the backup dir for the caller.
    print(bdir)
    return 0


def _cli_rollback(args) -> int:
    # The caller (bash) reads the pending manifest itself — that preserves the
    # original log ordering (the "Rolling back..." line is printed BEFORE the
    # restore). This subcommand does ONLY the restore cp given an explicit
    # backup_dir, so bash keeps its exact flow and the cp is delegated here.
    """CLI rollback: restore the given backup and print a JSON result; always returns 0."""
    bdir = args.backup_dir or ""
    # Restore the trees.
    ok = restore_snapshot(bdir, args.hub_root,
                          tree_list=args.tree or None,
                          chown_user=args.chown_user)
    # JSON result on stdout.
    payload = {"ok": ok, "backup_dir": bdir,
               "reason": "" if ok else "snapshot missing or restore failed; new version failed to boot"}
    json.dump(payload, sys.stdout)
    print("")
    return 0


def _cli_markbad(args) -> int:
    """CLI markbad: add a version to the bad-versions registry, optionally fixing file ownership."""
    # Add it.
    add_bad_version(args.version, state_dir=args.state_dir)
    # Optionally chown the registry file; errors are ignored.
    if args.chown_user:
        try:
            subprocess.run(
                ["chown", "{0}:{0}".format(args.chown_user), _bad_versions_path(args.state_dir)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        except Exception:
            pass
    return 0


def _cli_markbadcommit(args) -> int:
    """CLI markbadcommit: add a commit to the bad-commits registry, optionally fixing file ownership."""
    # Add it.
    add_bad_commit(args.commit, state_dir=args.state_dir)
    # Optionally chown the registry file; errors are ignored.
    if args.chown_user:
        try:
            subprocess.run(
                ["chown", "{0}:{0}".format(args.chown_user), _bad_commits_path(args.state_dir)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        except Exception:
            pass
    return 0


# Hub systemd unit file.
_LM_UNIT_PATH = "/etc/systemd/system/lm.service"


def _dedupe_unit_std_lines(unit_path: str, unit: str) -> bool:
    """Collapse repeated ``StandardOutput=`` / ``StandardError=`` directives
    (left by the old substring-matching heal) to the first of each. Returns
    True only if it rewrote the file. Best-effort; never raises."""
    # Keep only the first StandardOutput and StandardError lines.
    seen = set()
    out = []
    for line in unit.splitlines(keepends=True):
        key = line.split("=", 1)[0].strip()
        if key in ("StandardOutput", "StandardError"):
            if key in seen:
                continue
            seen.add(key)
        out.append(line)
    # Unchanged: nothing to write.
    s = "".join(out)
    if s == unit:
        return False
    # Write atomically; failure (e.g. not root) returns False.
    try:
        tmp = unit_path + ".heal.tmp"
        with open(tmp, "w") as f:
            f.write(s)
        os.replace(tmp, unit_path)
    except Exception:  # noqa: BLE001 — not root / read-only: leave it
        return False
    # Reload systemd; errors are ignored.
    try:
        subprocess.run(["systemctl", "daemon-reload"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:  # noqa: BLE001
        pass
    # Log and report the rewrite.
    logger.info("Healed lm.service: collapsed duplicate StandardOutput/"
                "StandardError lines.")
    return True


_CPU_PIN_LINES = "CPUAffinity=0\nEnvironment=PYTHON_CPU_COUNT=1\n"


def _pin_unit_to_cpu0(unit_path: str) -> bool:
    """Add ``CPUAffinity=0`` (+ ``PYTHON_CPU_COUNT=1``) before ``ExecStart=`` so
    the hub runs on CPU0 only, whatever the VM's core count. Returns True only
    if it rewrote the file. Best-effort; never raises."""
    import re
    try:
        with open(unit_path) as f:
            unit = f.read()
    except Exception:  # noqa: BLE001
        return False
    if re.search(r"(?m)^CPUAffinity=", unit) or not re.search(r"(?m)^ExecStart=", unit):
        return False
    s = re.sub(r"(?m)^ExecStart=", lambda m: _CPU_PIN_LINES + m.group(0), unit, count=1)
    try:
        tmp = unit_path + ".heal.tmp"
        with open(tmp, "w") as f:
            f.write(s)
        os.replace(tmp, unit_path)
    except Exception:  # noqa: BLE001 — not root / read-only: leave it
        return False
    try:
        subprocess.run(["systemctl", "daemon-reload"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:  # noqa: BLE001
        pass
    logger.info("Healed lm.service: pinned the hub to CPU0 (effective on the next restart).")
    return True


def heal_hub_service_unit(unit_path: str = _LM_UNIT_PATH) -> bool:
    """Run every lm.service heal; True if any of them rewrote the unit."""
    migrated = _migrate_oneshot_unit(unit_path)
    pinned = _pin_unit_to_cpu0(unit_path)
    return migrated or pinned


def _migrate_oneshot_unit(unit_path: str) -> bool:
    """Idempotently migrate lm.service from the legacy ``Type=oneshot`` +
    ``start_all.sh`` form (which nohup-detached the hub → ``MainPID=0``, no
    Restart/watchdog, and ``systemctl restart`` couldn't cleanly cycle it) to
    ``Type=exec`` running ``main.py`` directly so systemd tracks the hub.

    Runs best-effort from the ``clearpending`` CLI, which ``lm-update-restart``
    invokes AS ROOT after every successful self-update — so this fix reaches
    existing hubs via normal auto-update with no manual step and no change to the
    install-time helper. No-op when the unit is missing, already migrated, or we
    lack permission (invoked as svc_lm, not root — only the root call heals).
    The rewrite takes effect on the NEXT restart. Returns True if it rewrote."""
    # Read the unit; unreadable means nothing to heal.
    try:
        with open(unit_path) as f:
            unit = f.read()
    except Exception:
        return False
    import re
    # Match a real ``Type=oneshot`` DIRECTIVE line only. The current
    # install_all.sh unit mentions "Type=oneshot" in a COMMENT; a substring
    # test re-"healed" that already-migrated unit on every update and each
    # pass appended another StandardOutput/StandardError pair (LM-HUB grew
    # hundreds of them). A Type=exec unit carrying such duplicates is
    # repaired by collapsing them below.
    legacy = re.search(r"(?m)^Type=oneshot\s*$", unit) is not None
    if not legacy:
        return _dedupe_unit_std_lines(unit_path, unit)
    # Rewrite to Type=exec running main.py directly; permission and other errors return False.
    try:
        # Install base from WorkingDirectory, default /opt/lm.
        base = "/opt/lm"
        m = re.search(r"(?m)^WorkingDirectory=(.+)$", unit)
        if m and m.group(1).strip():
            base = m.group(1).strip()
        # Python and main.py paths.
        py = f"{base}/core/venv/bin/python3"
        main = f"{base}/core/src/main.py"
        # Switch the type and drop oneshot-only directives.
        s = re.sub(r"(?m)^Type=oneshot\s*$", "Type=exec", unit)
        s = re.sub(r"(?m)^RemainAfterExit=.*\n", "", s)
        s = re.sub(r"(?m)^Standard(Output|Error)=.*\n", "", s)
        # New ExecStart plus log redirection, and drop ExecStop.
        s = re.sub(r"(?m)^ExecStart=.*$",
                   f"ExecStart={py} {main}\n"
                   f"StandardOutput=append:/var/log/lm/hub.log\n"
                   f"StandardError=append:/var/log/lm/hub.log", s, count=1)
        s = re.sub(r"(?m)^ExecStop=.*\n", "", s)
        # Write atomically.
        tmp = unit_path + ".heal.tmp"
        with open(tmp, "w") as f:
            f.write(s)
        os.replace(tmp, unit_path)  # atomic — the unit is now healed
    except PermissionError:
        return False  # not root — the root clearpending invocation will heal
    except Exception as e:  # noqa: BLE001
        logger.warning("lm.service heal skipped: %s", e)
        return False
    # Reload is best-effort and separate so a missing/failed systemctl can't mask
    # the successful rewrite (the next restart picks up the file regardless).
    try:
        subprocess.run(["systemctl", "daemon-reload"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:  # noqa: BLE001
        pass
    # Log and report success.
    logger.info("Healed lm.service: Type=oneshot → Type=exec (systemd now tracks "
                "the hub as MainPID; effective on the next restart).")
    return True


def _cli_clearpending(args) -> int:
    """CLI clearpending: remove the pending manifest and try to heal lm.service."""
    # Remove the manifest.
    clear_pending(state_dir=args.state_dir)
    # Piggyback the one-time lm.service migration here: clearpending is the
    # root-executed step lm-update-restart runs after a successful update, so
    # this self-heals every hub via auto-update. Best-effort; never fails the
    # clearpending contract.
    try:
        heal_hub_service_unit()
    except Exception:
        pass
    return 0


def _cli_writefailed(args) -> int:
    """CLI writefailed: write the double-failure marker, optionally fixing file ownership."""
    # Write the marker.
    write_update_failed(args.to_version, args.backup_dir, args.reason,
                        state_dir=args.state_dir)
    # Optionally chown it; errors are ignored.
    if args.chown_user:
        try:
            subprocess.run(
                ["chown", "{0}:{0}".format(args.chown_user), _failed_path(args.state_dir)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        except Exception:
            pass
    return 0


def _cli_prune(args) -> int:
    """CLI prune: delete old snapshots and print how many were removed."""
    # Prune and print the count.
    removed = prune_backups(args.keep, state_dir=args.state_dir)
    print(removed)
    return 0


def main(argv=None) -> int:
    """Parse argv, run the chosen subcommand, and return its exit code."""
    # Set up logging, then the parser with one subcommand per operation.
    _configure_cli_logging()
    parser = argparse.ArgumentParser(prog="update_recovery", description="Update-recovery state machine CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def _add_state_dir(p):
        """Add the shared --state-dir option to parser p."""
        # Optional; defaults to the hub state dir.
        p.add_argument("--state-dir", default=None,
                       help="component state dir (default: hub /var/lib/lm/state)")

    # snapshot subcommand.
    p = sub.add_parser("snapshot", help="snapshot code trees and write pending manifest")
    p.add_argument("--hub-root", required=True)
    p.add_argument("--from-version", required=True)
    p.add_argument("--to-version", required=True)
    p.add_argument("--ts", default=None)
    p.add_argument("--tree", action="append", default=None,
                   help="tree relative to hub-root to snapshot (repeatable; default core/src WebUI)")
    _add_state_dir(p)
    p.add_argument("--chown-user", default=None)
    p.set_defaults(func=_cli_snapshot)

    # rollback subcommand.
    p = sub.add_parser("rollback", help="restore a snapshot back into hub-root")
    p.add_argument("--hub-root", required=True)
    p.add_argument("--backup-dir", required=True)
    p.add_argument("--tree", action="append", default=None,
                   help="tree to restore (repeatable; default core/src WebUI)")
    _add_state_dir(p)
    p.add_argument("--chown-user", default=None)
    p.set_defaults(func=_cli_rollback)

    # markbad subcommand.
    p = sub.add_parser("markbad", help="mark a version bad (skip re-pull)")
    p.add_argument("version")
    _add_state_dir(p)
    p.add_argument("--chown-user", default=None)
    p.set_defaults(func=_cli_markbad)

    # markbadcommit subcommand.
    p = sub.add_parser("markbadcommit", help="mark a commit SHA bad (skip re-pull)")
    p.add_argument("commit")
    _add_state_dir(p)
    p.add_argument("--chown-user", default=None)
    p.set_defaults(func=_cli_markbadcommit)

    # clearpending subcommand.
    p = sub.add_parser("clearpending", help="clear the pending-update manifest")
    _add_state_dir(p)
    p.set_defaults(func=_cli_clearpending)

    # writefailed subcommand.
    p = sub.add_parser("writefailed", help="write the double-failure marker")
    p.add_argument("--to-version", required=True)
    p.add_argument("--backup-dir", required=True)
    p.add_argument("--reason", required=True)
    _add_state_dir(p)
    p.add_argument("--chown-user", default=None)
    p.set_defaults(func=_cli_writefailed)

    # prune subcommand.
    p = sub.add_parser("prune", help="prune old snapshots (keep newest N)")
    p.add_argument("--keep", type=int, default=KEEP_BACKUPS)
    _add_state_dir(p)
    p.set_defaults(func=_cli_prune)

    # Parse and dispatch.
    args = parser.parse_args(argv)
    return args.func(args)


# Run as a script.
if __name__ == "__main__":
    sys.exit(main())