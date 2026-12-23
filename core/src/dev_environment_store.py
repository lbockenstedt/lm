"""Durable request records for a separately managed development environment."""

import copy
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager


class RequestConflict(ValueError):
    """An idempotency key was reused for a different request."""


class ObservationConflict(ValueError):
    """A worker attempted to write an outdated observation."""


class BranchCreationConflict(ValueError):
    """A branch-creation attempt is stale or already recorded."""


_OBSERVED_BY_DESIRED = {
    "running": ("queued", "resolving", "building", "starting", "ready", "degraded", "failed"),
    "stopped": ("stopping", "stopped", "failed"),
    "deleted": ("stopping", "deleted", "failed"),
}
_COMMIT_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_AB_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}\Z")
_AB_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z")
_UNCHANGED = object()


def validate_branch(name):
    """Accept an exact Git branch name, never an option or checkout expression."""
    if not isinstance(name, str) or not name:
        raise ValueError("Invalid branch name")
    try:
        if len(name.encode("utf-8")) > 255:
            raise ValueError("Invalid branch name")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid branch name") from exc
    if name.startswith(("-", "@{")):
        raise ValueError("Invalid branch name")
    try:
        result = subprocess.run(
            ["git", "check-ref-format", "--branch", name],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Unable to validate branch name") from exc
    if result.returncode or result.stdout.rstrip("\n") != name:
        raise ValueError("Invalid branch name")
    return name


class DevelopmentEnvironmentStore:
    """Store desired requests atomically; runtime execution is a separate concern."""

    def __init__(self, directory):
        """Use one private directory shared by cooperating manager processes."""
        self.directory = os.path.abspath(os.fspath(directory))
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        info = os.lstat(self.directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("Environment store must be a private directory owned by the manager")
        self.path = os.path.join(self.directory, "environments.json")
        self.lock_path = os.path.join(self.directory, ".environments.lock")

    @contextmanager
    def _locked(self):
        """Serialize reads and writes across manager processes."""
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _read(self):
        """Load the entire journal, rejecting a damaged or unknown format."""
        try:
            with open(self.path, encoding="utf-8") as file:
                data = json.load(file)
        except FileNotFoundError:
            return {"version": 1, "environments": {}}
        if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("environments"), dict):
            raise ValueError("Invalid development environment store")
        return data

    @staticmethod
    def _public(record):
        """Do not disclose request idempotency keys through status responses."""
        value = copy.deepcopy(record)
        value.pop("idempotency_key", None)
        return value

    def _write(self, data):
        """Durably replace the journal without exposing partial JSON."""
        fd, tmp = tempfile.mkstemp(prefix=".environments-", dir=self.directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(data, file, separators=(",", ":"), ensure_ascii=True)
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp, self.path)
            directory_fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def create(self, actor, idempotency_key, mode, branch, base_branch=None):
        """Record one request, returning the original record on a matching retry.

        Authentication and repository authorization belong to the caller.
        No branch or runtime resource is created by this method.
        """
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
            raise ValueError("Invalid actor")
        if not isinstance(idempotency_key, str) or not idempotency_key or len(idempotency_key) > 128:
            raise ValueError("Invalid idempotency key")
        if mode not in ("new", "existing"):
            raise ValueError("Invalid branch mode")
        branch = validate_branch(branch)
        if mode == "new":
            base_branch = validate_branch(base_branch)
        elif base_branch is not None:
            raise ValueError("An existing branch cannot specify a base branch")
        request = {"mode": mode, "branch": branch, "base_branch": base_branch}
        with self._locked():
            data = self._read()
            records = data["environments"]
            for record in records.values():
                if record["owner"] == actor and record["idempotency_key"] == idempotency_key:
                    if record["request"] != request:
                        raise RequestConflict("Idempotency key already used for a different request")
                    return self._public(record), False
            now = time.time()
            record = {
                "id": uuid.uuid4().hex,
                "owner": actor,
                "idempotency_key": idempotency_key,
                "request": request,
                "desired": "running",
                "observed": "queued",
                "generation": 1,
                "observation_version": 0,
                "requested_sha": None,
                "running_sha": None,
                "created_at": now,
                "updated_at": now,
            }
            records[record["id"]] = record
            self._write(data)
            return self._public(record), True

    def list(self):
        """Return independent record copies; authorization belongs to the caller."""
        with self._locked():
            data = self._read()
            return [self._public(record) for record in data["environments"].values()]

    def get(self, environment_id):
        """Return one independent record; authorization belongs to the caller."""
        with self._locked():
            record = self._read()["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            return self._public(record)

    def begin_branch_creation(self, environment_id, expected_generation, expected_version, base_sha):
        """Durably fence one branch-creation attempt before any external write."""
        if (type(expected_generation) is not int or expected_generation < 1
                or type(expected_version) is not int or expected_version < 0
                or not isinstance(base_sha, str) or not _COMMIT_SHA.fullmatch(base_sha)):
            raise ValueError("Invalid branch creation intent")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            generation = record.get("generation")
            version = record.get("observation_version", 0)
            if type(generation) is not int or generation < 1 or type(version) is not int or version < 0:
                raise ValueError("Invalid stored observation version")
            if generation != expected_generation or version != expected_version:
                raise ObservationConflict("Observation is stale")
            request = record.get("request")
            if (record.get("desired") != "running" or not isinstance(request, dict)
                    or request.get("mode") != "new"):
                raise ValueError("Branch creation requires a running new-branch request")
            if record.get("branch_creation") is not None:
                raise BranchCreationConflict("Branch creation already attempted")
            attempt = {"id": uuid.uuid4().hex, "state": "started", "base_sha": base_sha}
            record.update(branch_creation=attempt, observation_version=version + 1, updated_at=time.time())
            self._write(data)
            return self._public(record)

    def finish_branch_creation(self, environment_id, attempt_id, outcome, *, created_sha=None):
        """Record a single attempt's outcome even if desired state has changed."""
        if (not isinstance(attempt_id, str) or not re.fullmatch(r"[0-9a-f]{32}", attempt_id)
                or outcome not in ("created", "rejected", "unknown")):
            raise ValueError("Invalid branch creation outcome")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            attempt = record.get("branch_creation")
            version = record.get("observation_version", 0)
            if type(version) is not int or version < 0:
                raise ValueError("Invalid stored observation version")
            if not isinstance(attempt, dict) or attempt.get("id") != attempt_id:
                raise BranchCreationConflict("Branch creation attempt does not match")
            if attempt.get("backend") == "appbuilder":
                raise BranchCreationConflict("AppBuilder attempts require a bound result")
            base_sha = attempt.get("base_sha")
            if not isinstance(base_sha, str) or not _COMMIT_SHA.fullmatch(base_sha):
                raise ValueError("Invalid stored branch creation intent")
            if (outcome == "created" and created_sha != base_sha) or (outcome != "created" and created_sha is not None):
                raise ValueError("Invalid branch creation commit")
            if attempt.get("state") == outcome:
                return self._public(record)
            if attempt.get("state") != "started":
                raise BranchCreationConflict("Branch creation outcome already recorded")
            attempt["state"] = outcome
            record.update(observation_version=version + 1, updated_at=time.time())
            self._write(data)
            return self._public(record)

    def begin_ab_branch_creation(self, environment_id, expected_generation, expected_version, repository, base_sha):
        """Persist a single AB intent; the repository must come from trusted configuration."""
        if (type(expected_generation) is not int or expected_generation < 1
                or type(expected_version) is not int or expected_version < 0
                or not isinstance(repository, str) or not _AB_REPOSITORY.fullmatch(repository)
                or not isinstance(base_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", base_sha)):
            raise ValueError("Invalid AppBuilder branch creation intent")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            if (type(record.get("generation")) is not int
                    or type(record.get("observation_version")) is not int
                    or record["generation"] != expected_generation
                    or record["observation_version"] != expected_version):
                raise ObservationConflict("Observation is stale")
            request = record.get("request")
            if (record.get("desired") != "running" or not isinstance(request, dict)
                    or request.get("mode") != "new" or request.get("base_branch") != "dev"
                    or not isinstance(request.get("branch"), str)
                    or not _AB_BRANCH.fullmatch(request["branch"])):
                raise ValueError("AppBuilder branch creation requires a new branch from dev")
            try:
                tenant, actor = record["owner"].split(":")
                if str(uuid.UUID(tenant)) != tenant or str(uuid.UUID(actor)) != actor:
                    raise ValueError
            except (KeyError, AttributeError, TypeError, ValueError):
                raise ValueError("AppBuilder branch creation requires a canonical owner") from None
            if record.get("branch_creation") is not None:
                raise BranchCreationConflict("Branch creation already attempted")
            intent = {
                "action": "create_branch", "repository": repository, "branch": request["branch"],
                "base": "dev", "base_sha": base_sha, "tenant": tenant, "actor": actor,
            }
            attempt = {"id": uuid.uuid4().hex, "backend": "appbuilder", "state": "started",
                       "generation": expected_generation, "intent": intent, "base_sha": base_sha}
            record.update(branch_creation=attempt, observation_version=expected_version + 1,
                          updated_at=time.time())
            self._write(data)
            return self._public(record)

    def claim_ab_branch_dispatch(self, environment_id, operation_id, actor, intent,
                                 expected_generation, expected_version):
        """Claim one authorized dispatch under the manager's durable lock."""
        try:
            parsed = uuid.UUID(operation_id)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid AppBuilder operation") from None
        if (str(parsed) != operation_id or not isinstance(actor, str) or not isinstance(intent, dict)
                or type(expected_generation) is not int or expected_generation < 1
                or type(expected_version) is not int or expected_version < 0):
            raise ValueError("Invalid AppBuilder dispatch")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            attempt = record.get("branch_creation")
            if (type(record.get("generation")) is not int
                    or type(record.get("observation_version")) is not int
                    or record["generation"] != expected_generation
                    or record["observation_version"] != expected_version):
                raise ObservationConflict("Observation is stale")
            if (record.get("desired") != "running" or record.get("owner") != actor
                    or not isinstance(attempt, dict) or attempt.get("backend") != "appbuilder"
                    or attempt.get("id") != parsed.hex or attempt.get("intent") != intent
                    or attempt.get("generation") != expected_generation):
                raise BranchCreationConflict("AppBuilder dispatch does not match the stored intent")
            if attempt.get("state") != "started":
                raise BranchCreationConflict("AppBuilder dispatch already claimed")
            attempt["state"] = "dispatching"
            record.update(observation_version=expected_version + 1, updated_at=time.time())
            self._write(data)
            return self._public(record)

    def finish_ab_branch_creation(self, environment_id, operation_id, intent, status):
        """Record a verified AB result; IPC authentication belongs to the caller."""
        try:
            parsed = uuid.UUID(operation_id)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid AppBuilder operation") from None
        if (str(parsed) != operation_id or not isinstance(intent, dict)
                or status not in ("created", "conflict", "failed", "unknown", "pending", "writing")):
            raise ValueError("Invalid AppBuilder operation")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            attempt = record.get("branch_creation")
            version = record.get("observation_version")
            if (not isinstance(attempt, dict) or attempt.get("backend") != "appbuilder"
                    or attempt.get("id") != parsed.hex or attempt.get("intent") != intent):
                raise BranchCreationConflict("AppBuilder result does not match the stored intent")
            if type(version) is not int or version < 0:
                raise ValueError("Invalid stored observation version")
            if status in ("pending", "writing"):
                if attempt.get("state") != "dispatching":
                    raise BranchCreationConflict("Branch creation outcome already recorded")
                return self._public(record)
            outcome = {"created": "created", "conflict": "rejected",
                       "failed": "rejected", "unknown": "unknown"}[status]
            if attempt.get("state") == outcome:
                return self._public(record)
            if attempt.get("state") != "dispatching":
                raise BranchCreationConflict("Branch creation outcome already recorded")
            attempt["state"] = outcome
            record.update(observation_version=version + 1, updated_at=time.time())
            self._write(data)
            return self._public(record)

    def recover_ab_branch_creations(self):
        """Hold unfinished attempts after restart; caller must own the manager exclusively."""
        with self._locked():
            data = self._read()
            recovered = 0
            for record in data["environments"].values():
                attempt = record.get("branch_creation")
                if (isinstance(attempt, dict) and attempt.get("backend") == "appbuilder"
                        and attempt.get("state") in ("started", "dispatching")):
                    version = record.get("observation_version")
                    if type(version) is not int or version < 0:
                        raise ValueError("Invalid stored observation version")
                    attempt["state"] = "unknown"
                    record.update(observation_version=version + 1, updated_at=time.time())
                    recovered += 1
            if recovered:
                self._write(data)
            return recovered

    def record_observed(self, environment_id, expected_generation, expected_version, observed,
                        *, requested_sha=_UNCHANGED, running_sha=_UNCHANGED):
        """Fence trusted observations; the caller must verify readiness and own its worker lease."""
        if (type(expected_generation) is not int or expected_generation < 1
                or type(expected_version) is not int or expected_version < 0):
            raise ValueError("Invalid observation version")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            generation = record.get("generation")
            version = record.get("observation_version", 0)
            if type(generation) is not int or generation < 1 or type(version) is not int or version < 0:
                raise ValueError("Invalid stored observation version")
            if generation != expected_generation or version != expected_version:
                raise ObservationConflict("Observation is stale")
            desired = record.get("desired")
            if (not isinstance(desired, str) or desired not in _OBSERVED_BY_DESIRED
                    or not isinstance(observed, str) or observed not in _OBSERVED_BY_DESIRED[desired]):
                raise ValueError("Invalid observed state")
            requested = record.get("requested_sha") if requested_sha is _UNCHANGED else requested_sha
            running = record.get("running_sha") if running_sha is _UNCHANGED else running_sha
            for sha in (requested, running):
                if sha is not None and (not isinstance(sha, str) or not _COMMIT_SHA.fullmatch(sha)):
                    raise ValueError("Invalid observed commit")
            if observed == "ready" and (requested is None or requested != running):
                raise ValueError("Ready requires the requested commit to be running")
            request = record.get("request")
            if not isinstance(request, dict) or request.get("mode") not in ("new", "existing"):
                raise ValueError("Invalid stored request")
            creation = record.get("branch_creation")
            if (observed == "ready" and request["mode"] == "new"
                    and (not isinstance(creation, dict) or creation.get("state") != "created")):
                raise ValueError("Ready requires confirmed branch creation")
            if observed in ("stopped", "deleted") and running is not None:
                raise ValueError("Stopped environments cannot have a running commit")
            record.update(observed=observed, requested_sha=requested, running_sha=running,
                          observation_version=version + 1, updated_at=time.time())
            self._write(data)
            return self._public(record)

    def set_desired(self, environment_id, desired, actor, *, admin=False):
        """Persist an authorized stop or delete request without claiming completion."""
        if desired not in ("stopped", "deleted"):
            raise ValueError("Invalid desired state")
        with self._locked():
            data = self._read()
            record = data["environments"].get(environment_id)
            if record is None:
                raise KeyError(environment_id)
            if actor != record["owner"] and admin is not True:
                raise PermissionError("Only the owner or an administrator can manage this environment")
            if record["desired"] == "deleted" and desired != "deleted":
                raise ValueError("Cannot change a deleted environment")
            if record["desired"] != desired:
                record["desired"] = desired
                record["generation"] += 1
                record["updated_at"] = time.time()
                self._write(data)
            return self._public(record)
