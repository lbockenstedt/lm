"""Default-off fence preparation, not a lifecycle or publication authority.

This unmounted prototype uses the existing store lock and atomic replacement.
It cannot establish exclusive ownership, detect rollback, reconcile an uncertain
write across processes, or verify containment. Never run it against a live store
or use its output to authorize execution or feed delivery.
Terminal store state is a worker-reported precondition, not containment evidence.
"""

import copy
import json
import math
import re
import uuid

_ID = re.compile(r"[0-9a-f]{32}\Z")
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_MAX_GENERATION = (1 << 31) - 1


class FenceMigrationError(Exception):
    """Offline preparation is disabled or an existing record is invalid."""


class FenceMigrationUncertain(FenceMigrationError):
    """A store write failed and its outcome must not be inferred."""


def _policy(value):
    """Apply the portal's printable bounded policy-revision shape."""
    return (
        type(value) is str and 0 < len(value) <= 256
        and all(33 <= ord(char) <= 126 for char in value)
    )


def _validate(key, record):
    """Reject ambiguous records without changing the existing store."""
    if (
        type(key) is not str or _ID.fullmatch(key) is None
        or type(record) is not dict or record.get("id") != key
        or type(record.get("owner")) is not str or not record["owner"].strip()
        or type(record.get("idempotency_key")) is not str or not record["idempotency_key"]
        or type(record.get("generation")) is not int
        or not 1 <= record["generation"] <= _MAX_GENERATION
        or type(record.get("observation_version")) is not int
        or record["observation_version"] < 0
        or record.get("desired") not in ("stopped", "deleted")
        or record.get("observed") != record.get("desired")
        or "running_sha" not in record or record["running_sha"] is not None
        or "requested_sha" not in record
        or (record["requested_sha"] is not None and (
            type(record["requested_sha"]) is not str
            or _SHA.fullmatch(record["requested_sha"]) is None
        ))
    ):
        raise FenceMigrationError("invalid legacy environment")
    request = record.get("request")
    attempt = record.get("branch_creation")
    if (
        type(request) is not dict or request.get("mode") not in ("new", "existing")
        or type(request.get("branch")) is not str or not request["branch"]
        or "base_branch" not in request
        or (request["mode"] == "new" and (
            type(request["base_branch"]) is not str or not request["base_branch"]
        ))
        or (request["mode"] == "existing" and request["base_branch"] is not None)
        or any(type(record.get(key)) not in (int, float) or not math.isfinite(record[key])
               for key in ("created_at", "updated_at"))
        or (type(attempt) is dict and attempt.get("state") in ("started", "dispatching"))
    ):
        raise FenceMigrationError("invalid legacy environment")
    has_incarnation = "incarnation" in record
    has_policy = "policy_revision" in record
    if has_incarnation != has_policy:
        raise FenceMigrationError("partial environment fence")
    if has_incarnation and (
        type(record["incarnation"]) is not str or _ID.fullmatch(record["incarnation"]) is None
        or not _policy(record["policy_revision"])
    ):
        raise FenceMigrationError("invalid environment fence")


def _unique(pairs):
    """Reject duplicate keys at every JSON object level."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise FenceMigrationError("duplicate legacy JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    """Reject nonstandard JSON numeric constants."""
    raise FenceMigrationError("invalid legacy JSON constant")


def _finite_float(value):
    """Reject overflow to non-finite numbers anywhere in the stored document."""
    parsed = float(value)
    if not math.isfinite(parsed):
        raise FenceMigrationError("invalid legacy JSON number")
    return parsed


def _read_strict(store):
    """Read under the store lock without discarding malformed JSON details."""
    try:
        with open(store.path, encoding="utf-8") as file:
            data = json.load(
                file, object_pairs_hook=_unique, parse_constant=_reject_constant,
                parse_float=_finite_float,
            )
    except FileNotFoundError:
        return {"version": 1, "environments": {}}
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise FenceMigrationError("legacy store unavailable or invalid") from exc
    if (
        type(data) is not dict or type(data.get("version")) is not int or data["version"] != 1
        or type(data.get("environments")) is not dict
    ):
        raise FenceMigrationError("invalid legacy store")
    return data


class OfflineFenceMigration:
    """Prepare existing records only; new records and policy writers remain unwired."""

    def __init__(self, store, *, enabled=False):
        """Require deliberate test-only opt-in before accessing the supplied store."""
        if enabled is not True:
            raise FenceMigrationError("offline fence preparation disabled")
        self._store = store
        self._uncertain = False

    def prepare(self):
        """Add missing fence pairs in one locked replacement without repairing partial data."""
        if self._uncertain:
            raise FenceMigrationUncertain("previous migration outcome unknown")
        with self._store._locked():
            original = _read_strict(self._store)
            records = original["environments"]
            for key, record in records.items():
                _validate(key, record)
            existing = {
                record["incarnation"] for record in records.values() if "incarnation" in record
            }
            if len(existing) != sum("incarnation" in record for record in records.values()):
                raise FenceMigrationError("duplicate environment incarnation")
            migrated = copy.deepcopy(original)
            changed = 0
            for record in migrated["environments"].values():
                if "incarnation" in record:
                    continue
                incarnation = uuid.uuid4().hex
                if incarnation in existing:
                    raise FenceMigrationError("environment incarnation collision")
                existing.add(incarnation)
                record["incarnation"] = incarnation
                record["policy_revision"] = uuid.uuid4().hex
                changed += 1
            if changed:
                try:
                    self._store._write(migrated)
                except OSError as exc:
                    self._uncertain = True
                    raise FenceMigrationUncertain("migration write outcome unknown") from exc
                except BaseException:
                    self._uncertain = True
                    raise
            return changed
