"""Disabled-by-default static input validation, never a builder or execution grant.

Only a trusted operator supplies the approved manifest digest. All inputs are
immutable bytes; this module neither extracts archives nor imports branch code.
Approval/integrity checks do not establish dependency closure, wheel ABI,
source-to-Git correspondence, a trusted recipe or a safe execution boundary.
"""

import hashlib
import io
import json
import re
import tarfile
from dataclasses import dataclass

DIGEST = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
PACKAGE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
TAG = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")
LOCK_LINE = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*)"
                       r" --hash=sha256:([0-9a-f]{64})")
MAX_MANIFEST = 65536
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_SOURCE_ENTRIES = 4096
MAX_WHEELS = 128
MAX_WHEEL = 16 * 1024 * 1024
MAX_WHEEL_TOTAL = 64 * 1024 * 1024
REQUIRED_SOURCE = frozenset({"core/src/main.py", "core/requirements.txt", "WebUI/index.html"})


class ArtifactValidationError(ValueError):
    """A sanitized rejection of disabled, unapproved or malformed static inputs."""


@dataclass(frozen=True)
class ValidationPolicy:
    """Explicit private-operator opt-in and out-of-band approval, never manifest fields."""

    enabled: bool = False
    approved_manifest_sha256: str | None = None

    def __post_init__(self) -> None:
        """Reject ambiguous flags or invalid operator approval identifiers."""
        if type(self.enabled) is not bool:
            raise ArtifactValidationError("validator enablement must be boolean")
        digest = self.approved_manifest_sha256
        if digest is not None and (type(digest) is not str or not DIGEST.fullmatch(digest)):
            raise ArtifactValidationError("invalid operator manifest approval")


@dataclass(frozen=True)
class ValidationReport:
    """Integrity/path-check receipt only; never image readiness or execution authority."""

    manifest_sha256: str
    source_files: int
    source_bytes: int
    wheel_count: int


def _digest(value: bytes) -> str:
    """Hash immutable input without reading files or invoking external tooling."""
    return hashlib.sha256(value).hexdigest()


def _object(pairs: list[tuple[str, object]]) -> dict:
    """Reject duplicate JSON keys instead of accepting parser-dependent approval."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ArtifactValidationError("duplicate manifest field")
        result[key] = value
    return result


def _constant(_value: str) -> None:
    """Reject non-standard JSON numerical constants."""
    raise ArtifactValidationError("invalid manifest JSON constant")


def _manifest(raw: bytes) -> dict:
    """Validate one exact schema and conservative release-version wheel inventory."""
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                              parse_constant=_constant)
    except ArtifactValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ArtifactValidationError("malformed manifest JSON") from exc
    fields = {"schema_version", "source_commit", "base_image_digest", "recipe_sha256",
              "python_version", "platform", "source_archive_sha256",
              "requirements_lock_sha256", "wheels"}
    if type(document) is not dict or set(document) != fields:
        raise ArtifactValidationError("unsupported manifest fields")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ArtifactValidationError("unsupported manifest version")
    if (type(document["source_commit"]) is not str
            or not COMMIT.fullmatch(document["source_commit"])
            or document["python_version"] != "3.11"
            or document["platform"] not in ("linux/amd64", "linux/arm64")):
        raise ArtifactValidationError("unsupported source/interpreter/platform declaration")
    for name in ("recipe_sha256", "source_archive_sha256", "requirements_lock_sha256"):
        if type(document[name]) is not str or not DIGEST.fullmatch(document[name]):
            raise ArtifactValidationError("invalid manifest input digest")
    base = document["base_image_digest"]
    if type(base) is not str or not base.startswith("sha256:") or not DIGEST.fullmatch(base[7:]):
        raise ArtifactValidationError("immutable base image digest required")
    inventory = document["wheels"]
    if type(inventory) is not list or not 1 <= len(inventory) <= MAX_WHEELS:
        raise ArtifactValidationError("invalid bounded wheel inventory")
    names, files = set(), set()
    for row in inventory:
        if type(row) is not dict or set(row) != {"name", "version", "filename", "sha256"}:
            raise ArtifactValidationError("unsupported wheel inventory fields")
        if (any(type(value) is not str for value in row.values())
                or len(row["name"]) > 100 or not PACKAGE.fullmatch(row["name"])
                or len(row["version"]) > 64 or not VERSION.fullmatch(row["version"])
                or not DIGEST.fullmatch(row["sha256"])):
            raise ArtifactValidationError("invalid wheel identity/version/digest")
        filename = row["filename"]
        parts = filename.removesuffix(".whl").split("-")
        if (len(filename) > 255 or not filename.endswith(".whl") or len(parts) not in (5, 6)
                or parts[0] != row["name"].replace("-", "_") or parts[1] != row["version"]
                or any(not TAG.fullmatch(part) for part in parts[2:])
                or (len(parts) == 6 and not parts[2][0].isdigit())):
            raise ArtifactValidationError("invalid wheel filename")
        if row["name"] in names or filename in files:
            raise ArtifactValidationError("duplicate wheel identity or filename")
        names.add(row["name"])
        files.add(filename)
    return document


def _lock(raw: bytes, inventory: list[dict]) -> None:
    """Require one exact numeric release pin/hash per declared wheel, not dependency resolution."""
    try:
        text = raw.decode("ascii")
    except UnicodeError as exc:
        raise ArtifactValidationError("lock must be ASCII") from exc
    expected = {row["name"]: (row["version"], row["sha256"]) for row in inventory}
    seen = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        match = LOCK_LINE.fullmatch(line)
        if match is None or match[1] in seen:
            raise ArtifactValidationError("lock requires unique exact pins and one SHA256 hash")
        seen[match[1]] = (match[2], match[3])
    if seen != expected:
        raise ArtifactValidationError("lock does not match the complete declared wheel inventory")


def _source_path(name: str, directory: bool) -> str:
    """Allow only canonical portable source paths, never runtime data or host paths."""
    if directory and name.endswith("/"):
        name = name[:-1]
    parts = name.split("/")
    if (len(name) > 240 or any(not COMPONENT.fullmatch(part) for part in parts)
            or any(part in ("keys.json", "hub_secret.json", "state_cache.json") for part in parts)):
        raise ArtifactValidationError("unsafe source archive path")
    if directory and name in ("core", "core/src", "WebUI"):
        return name
    if name.startswith(("core/src/", "WebUI/")) or (not directory and name == "core/requirements.txt"):
        return name
    raise ArtifactValidationError("source archive path outside approved source roots")


def _archive(raw: bytes, source_commit: str) -> tuple[int, int]:
    """Inspect bounded uncompressed tar metadata without extracting or executing any member."""
    if len(raw) % 512:
        raise ArtifactValidationError("source archive must be a complete uncompressed tar")
    entries, files, total, end = {}, set(), 0, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                if len(entries) >= MAX_SOURCE_ENTRIES:
                    raise ArtifactValidationError("source archive entry limit exceeded")
                if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                        or member.sparse is not None or member.mode & ~0o777):
                    raise ArtifactValidationError("source archive contains privileged or nonregular entries")
                if (set(member.pax_headers) - {"comment"}
                        or ("comment" in member.pax_headers
                            and member.pax_headers["comment"] != source_commit)):
                    raise ArtifactValidationError("unsupported source archive extended metadata")
                directory = member.type == tarfile.DIRTYPE
                name = _source_path(member.name, directory)
                if name in entries:
                    raise ArtifactValidationError("duplicate source archive path")
                if member.size < 0 or member.size > MAX_FILE or (directory and member.size != 0):
                    raise ArtifactValidationError("source archive member size limit exceeded")
                entries[name] = directory
                if not directory:
                    files.add(name)
                    total += member.size
                end = max(end, member.offset_data + ((member.size + 511) // 512) * 512)
    except ArtifactValidationError:
        raise
    except (tarfile.TarError, ValueError, OverflowError, RecursionError, IndexError, KeyError) as exc:
        raise ArtifactValidationError("malformed uncompressed source archive") from exc
    # Reject concatenated/polyglot archives and a missing canonical end marker.
    padding = raw[end:]
    if end > len(raw) or len(padding) < 1024 or any(padding):
        raise ArtifactValidationError("invalid source archive end marker or trailing payload")
    for name in entries:
        parts = name.split("/")
        if any(entries.get("/".join(parts[:index])) is False for index in range(1, len(parts))):
            raise ArtifactValidationError("source archive file/directory collision")
    if not REQUIRED_SOURCE <= files:
        raise ArtifactValidationError("required hub source files missing")
    return len(files), total


def validate_inputs(manifest: bytes, source_archive: bytes, requirements_lock: bytes,
                    wheels: dict[str, bytes], *, policy: ValidationPolicy = ValidationPolicy()
                    ) -> ValidationReport:
    """Validate approved in-memory inputs only; disabled unless a private operator opts in."""
    if type(policy) is not ValidationPolicy:
        raise ArtifactValidationError("private validation policy required")
    if not policy.enabled:
        raise ArtifactValidationError("offline artifact validator disabled")
    if policy.approved_manifest_sha256 is None:
        raise ArtifactValidationError("operator manifest approval required")
    if (any(type(value) is not bytes for value in (manifest, source_archive, requirements_lock))
            or not 0 < len(manifest) <= MAX_MANIFEST
            or not 0 < len(source_archive) <= MAX_ARCHIVE
            or not 0 < len(requirements_lock) <= MAX_MANIFEST):
        raise ArtifactValidationError("immutable bounded artifact inputs required")
    manifest_digest = _digest(manifest)
    if manifest_digest != policy.approved_manifest_sha256:
        raise ArtifactValidationError("manifest not approved by operator")
    document = _manifest(manifest)
    if type(wheels) is not dict or len(wheels) > MAX_WHEELS:
        raise ArtifactValidationError("immutable bounded wheel inputs required")
    snapshot = wheels.copy()
    if any(type(key) is not str or type(value) is not bytes
           or not 0 < len(value) <= MAX_WHEEL for key, value in snapshot.items()):
        raise ArtifactValidationError("immutable bounded wheel inputs required")
    if sum(map(len, snapshot.values())) > MAX_WHEEL_TOTAL:
        raise ArtifactValidationError("wheel input byte limit exceeded")
    inventory = document["wheels"]
    if set(snapshot) != {row["filename"] for row in inventory}:
        raise ArtifactValidationError("wheel inputs do not match declared inventory")
    if (_digest(source_archive) != document["source_archive_sha256"]
            or _digest(requirements_lock) != document["requirements_lock_sha256"]
            or any(_digest(snapshot[row["filename"]]) != row["sha256"] for row in inventory)):
        raise ArtifactValidationError("artifact input digest mismatch")
    _lock(requirements_lock, inventory)
    files, size = _archive(source_archive, document["source_commit"])
    return ValidationReport(manifest_digest, files, size, len(inventory))
