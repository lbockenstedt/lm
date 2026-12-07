"""Durable, non-secret recovery markers for API-token mutations."""

import json
import os
import re
import tempfile


_OPERATION_ID = re.compile(r"^[0-9a-f]{32}$")
_FAMILY_ID = re.compile(r"^[0-9a-f]{16}$")


def _validate(marker):
    """Reject malformed markers rather than treating an incomplete write as clean."""
    if not isinstance(marker, dict) or set(marker) != {"operation", "families"}:
        raise ValueError("invalid API token recovery marker")
    operation = marker["operation"]
    families = marker["families"]
    if (not isinstance(operation, str) or not _OPERATION_ID.fullmatch(operation)
            or not isinstance(families, list)
            or any(not isinstance(family, str)
                   or (family != "*" and not _FAMILY_ID.fullmatch(family))
                   for family in families)):
        raise ValueError("invalid API token recovery marker")
    return {"operation": operation, "families": sorted(set(families))}


def _sync_directory(path):
    """Make a marker rename or removal durable before reporting success."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path):
    """Return a validated marker, or None only when the marker is absent."""
    try:
        with open(path, encoding="utf-8") as handle:
            return _validate(json.load(handle))
    except FileNotFoundError:
        return None


def write(path, operation, families):
    """Persist an operation ID and affected family IDs, never token hashes."""
    marker = _validate({"operation": operation, "families": list(families)})
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".api-token-recovery-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(marker, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        _sync_directory(directory)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def clear(path, operation):
    """Remove only the marker for the completed operation."""
    marker = read(path)
    if marker is None or marker["operation"] != operation:
        raise ValueError("API token recovery operation does not match")
    os.unlink(path)
    _sync_directory(os.path.dirname(path) or ".")
