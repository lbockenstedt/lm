"""Default-off, in-memory build-input checks, never an isolated builder or execution grant."""

import base64
import csv
import hashlib
import io
import re
import stat
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field
from email import policy as email_policy
from email.parser import BytesParser

from . import artifacts
from .artifacts import ArtifactValidationError as Rejected

MAX_PROOF = 16 * 1024 * 1024
MAX_METADATA = 65536
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9./:_-]{0,199}")
BLOCKERS = ("repository_origin_and_recipe_not_attested", "target_python_and_abi_unverified",
            "actual_imports_boot_and_writable_paths_unverified", "isolated_builder_not_implemented",
            "host_runtime_isolation_unverified")


@dataclass(frozen=True)
class BuildInputPolicy:
    """Private approvals; none may be accepted from branch/browser-controlled configuration."""

    enabled: bool = False
    approved_manifest_sha256: str | None = None
    approved_repository: str | None = None
    approved_source_commit: str | None = None
    approved_source_proof_sha256: str | None = None

    def __post_init__(self) -> None:
        """Reject ambiguous approval shapes before any parser is invoked."""
        if type(self.enabled) is not bool:
            raise Rejected("build input enablement must be boolean")
        patterns = ((self.approved_manifest_sha256, artifacts.DIGEST),
                    (self.approved_repository, REPOSITORY),
                    (self.approved_source_commit, artifacts.COMMIT),
                    (self.approved_source_proof_sha256, artifacts.DIGEST))
        if any(value is not None and (type(value) is not str or not pattern.fullmatch(value))
               for value, pattern in patterns):
            raise Rejected("invalid private build input approval")


@dataclass(frozen=True)
class BuildInputReport:
    """Approved candidate correspondence/declared closure only, not authenticity or readiness."""

    manifest_sha256: str
    source_proof_sha256: str
    source_commit: str
    source_files: int
    wheel_count: int
    requirements_checked: int
    python_constraints: tuple[str, ...]
    execution_authorized: bool = field(default=False, init=False)
    activation_blockers: tuple[str, ...] = field(default=BLOCKERS, init=False)


def _proof_inputs(repository: str, commit: bytes, trees: dict[str, bytes]) -> dict[str, bytes]:
    """Snapshot bounded immutable proof bytes without fetching or trusting a repository origin."""
    if (type(repository) is not str or not REPOSITORY.fullmatch(repository)
            or type(commit) is not bytes or not 0 < len(commit) <= MAX_METADATA
            or type(trees) is not dict or not 1 <= len(trees) <= artifacts.MAX_SOURCE_ENTRIES):
        raise Rejected("bounded immutable Git proof required")
    snapshot = trees.copy()
    if (any(type(key) is not str or not artifacts.COMMIT.fullmatch(key)
            or type(value) is not bytes or len(value) > MAX_PROOF for key, value in snapshot.items())
            or sum(map(len, snapshot.values())) > MAX_PROOF):
        raise Rejected("Git proof bounds exceeded")
    return snapshot


def source_proof_digest(repository: str, commit: bytes, trees: dict[str, bytes], archive: bytes) -> str:
    """Hash exact candidate bytes for OUT-OF-BAND approval, not self-issued provenance authority."""
    snapshot = _proof_inputs(repository, commit, trees)
    if type(archive) is not bytes or not 0 < len(archive) <= artifacts.MAX_ARCHIVE:
        raise Rejected("bounded immutable source archive required")
    digest = hashlib.sha256(b"lm-offline-source-proof-v1\0")
    for value in (repository.encode("ascii"), commit, hashlib.sha256(archive).digest()):
        digest.update(len(value).to_bytes(8, "big") + value)
    for key in sorted(snapshot):
        value = snapshot[key]
        digest.update(key.encode("ascii") + len(value).to_bytes(8, "big") + value)
    return digest.hexdigest()


def _git_digest(kind: bytes, data: bytes, width: int) -> str:
    """Compute Git object identity; SHA1 alone is not the private SHA256 candidate approval."""
    framed = kind + b" " + str(len(data)).encode("ascii") + b"\0" + data
    return (hashlib.sha1(framed, usedforsecurity=False).hexdigest() if width == 40
            else hashlib.sha256(framed).hexdigest())


def _tree(data: bytes, width: int) -> dict[str, tuple[bytes, str]]:
    """Parse bounded canonical Git tree entries; reject unsupported names/modes, never normalize."""
    entries, offset, previous = {}, 0, None
    while offset < len(data):
        space, end = data.find(b" ", offset), data.find(b"\0", offset)
        if space < offset or end <= space or end + 1 + width // 2 > len(data):
            raise Rejected("malformed Git tree entry")
        mode, raw_name = data[offset:space], data[space + 1:end]
        if (mode not in (b"40000", b"100644", b"100755", b"120000", b"160000")
                or not raw_name or len(raw_name) > 240 or raw_name in (b".", b"..", b".git")
                or any(byte < 32 or byte > 126 for byte in raw_name)
                or b"/" in raw_name or b"\\" in raw_name):
            raise Rejected("unsupported Git tree metadata")
        name = raw_name.decode("ascii")
        order = raw_name + (b"/" if mode == b"40000" else b"")
        if name in entries or (previous is not None and order <= previous):
            raise Rejected("noncanonical or duplicate Git tree entry")
        entries[name] = (mode, data[end + 1:end + 1 + width // 2].hex())
        previous, offset = order, end + 1 + width // 2
        if len(entries) > artifacts.MAX_SOURCE_ENTRIES:
            raise Rejected("Git tree entry limit exceeded")
    return entries


def _source_files(archive: bytes) -> dict[str, tuple[int, bytes | None]]:
    """Read already-approved regular tar members into bounded memory, never extract to disk."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as stream:
        for member in stream:
            if member.isdir():
                if member.mode != 0o755:
                    raise Rejected("unsupported source directory permissions")
                files[member.name.removesuffix("/")] = (member.mode, None)
                continue
            if member.mode not in (0o644, 0o755):
                raise Rejected("source permissions do not match canonical Git modes")
            handle = stream.extractfile(member)
            if handle is None:
                raise Rejected("source member unreadable")
            with handle:
                data = handle.read(artifacts.MAX_FILE + 1)
            if len(data) != member.size:
                raise Rejected("source member content length mismatch")
            files[member.name] = (member.mode, data)
    return files


def _source(commit: bytes, trees: dict[str, bytes], archive: bytes, oid: str) -> dict[str, bytes]:
    """Check each selected file's full root-to-leaf membership in the approved candidate."""
    width = len(oid)
    if _git_digest(b"commit", commit, width) != oid or b"\0" in commit:
        raise Rejected("commit object does not match approved identity")
    header, separator, _message = commit.partition(b"\n\n")
    lines = header.split(b"\n")
    if not separator or not re.fullmatch(rb"tree [0-9a-f]{" + str(width).encode() + rb"}", lines[0]):
        raise Rejected("unsupported Git commit header")
    index = 1
    while index < len(lines) and lines[index].startswith(b"parent "):
        if not re.fullmatch(rb"parent [0-9a-f]{" + str(width).encode() + rb"}", lines[index]):
            raise Rejected("unsupported Git parent identity")
        index += 1
    if (len(lines) != index + 2 or not lines[index].startswith(b"author ")
            or not lines[index + 1].startswith(b"committer ")):
        raise Rejected("unsupported Git commit metadata")
    parsed, count = {}, 0
    for key, raw in trees.items():
        if len(key) != width or _git_digest(b"tree", raw, width) != key:
            raise Rejected("Git tree proof identity mismatch")
        parsed[key] = _tree(raw, width)
        count += len(parsed[key])
        if count > artifacts.MAX_SOURCE_ENTRIES:
            raise Rejected("aggregate Git tree entry limit exceeded")
    files = _source_files(archive)
    for path, (permissions, data) in files.items():
        current, parts = lines[0][5:].decode("ascii"), path.split("/")
        for position, part in enumerate(parts):
            if current not in parsed or part not in parsed[current]:
                raise Rejected("incomplete source Git membership proof")
            mode, current = parsed[current][part]
            if position < len(parts) - 1 and mode != b"40000":
                raise Rejected("source parent is not a Git tree")
        if data is None:
            if mode != b"40000" or current not in parsed:
                raise Rejected("source directory differs from approved Git candidate")
            continue
        expected = b"100755" if permissions == 0o755 else b"100644"
        if mode != expected or _git_digest(b"blob", data, width) != current:
            raise Rejected("source bytes/mode differ from approved Git candidate")
    return {path: value[1] for path, value in files.items() if value[1] is not None}


def _wheel_path(name: str) -> None:
    """Reject noncanonical portable ZIP paths, installer schemes and known startup/native hooks."""
    parts = name.removesuffix("/").split("/")
    if (len(name) > 240 or any(not artifacts.COMPONENT.fullmatch(part) for part in parts)
            or parts[0].endswith(".data")
            or name.lower().endswith((".pth", ".so", ".pyd", ".dll", ".dylib"))):
        raise Rejected("unsupported wheel path or startup/native hook")


def _zip_preflight(raw: bytes) -> None:
    """Bound central-directory parsing before ZipFile allocates its member list."""
    if len(raw) < 22 or raw[-22:-18] != b"PK\x05\x06":
        raise Rejected("wheel requires canonical ZIP end record without comments")
    _magic, disk, central_disk, disk_count, count, size, offset, comment = struct.unpack(
        "<4s4H2LH", raw[-22:])
    if (disk or central_disk or comment or disk_count != count or not 1 <= count <= 4096
            or offset + size != len(raw) - 22):
        raise Rejected("unsupported ZIP64/multidisk/member count")
    cursor, bounds = offset, []
    for _number in range(count):
        if cursor + 46 > len(raw) - 22 or raw[cursor:cursor + 4] != b"PK\x01\x02":
            raise Rejected("malformed wheel central directory")
        flags, method = struct.unpack_from("<2H", raw, cursor + 8)
        compressed, expanded = struct.unpack_from("<2L", raw, cursor + 20)
        length, extra, annotation = struct.unpack_from("<3H", raw, cursor + 28)
        local = struct.unpack_from("<L", raw, cursor + 42)[0]
        end = cursor + 46 + length
        if (flags & ~0x800 or method not in (0, 8) or extra or annotation
                or struct.unpack_from("<H", raw, cursor + 34)[0]
                or not 1 <= length <= 240 or end > offset + size or expanded > artifacts.MAX_FILE
                or local + 30 > offset or raw[local:local + 4] != b"PK\x03\x04"):
            raise Rejected("unsupported wheel ZIP metadata")
        local_flags, local_method = struct.unpack_from("<2H", raw, local + 6)
        local_length, local_extra = struct.unpack_from("<2H", raw, local + 26)
        if (local_flags != flags or local_method != method or local_extra or local_length != length
                or raw[local + 14:local + 26] != raw[cursor + 16:cursor + 28]
                or raw[local + 30:local + 30 + length] != raw[cursor + 46:end]):
            raise Rejected("wheel local/central metadata mismatch")
        data_end = local + 30 + length + compressed
        if data_end > offset:
            raise Rejected("overlapping wheel payload")
        bounds.append((local, data_end))
        cursor = end
    if cursor != offset + size:
        raise Rejected("wheel central count/size mismatch")
    previous = 0
    for start, end in sorted(bounds):
        if start != previous:
            raise Rejected("wheel has overlapping, leading or hidden payload")
        previous = end
    if previous != offset:
        raise Rejected("wheel has trailing hidden payload")


def _headers(raw: bytes):
    """Parse bounded UTF8 metadata without interpreting payload code."""
    if len(raw) > MAX_METADATA:
        raise Rejected("wheel metadata exceeds limit")
    raw.decode("utf-8")
    message = BytesParser(policy=email_policy.default).parsebytes(raw)
    if message.defects:
        raise Rejected("malformed wheel metadata")
    return message


def _single(message, name: str, *, optional: bool = False) -> str | None:
    """Require unambiguous singleton wheel identity/constraint fields."""
    values = message.get_all(name, [])
    if not values and optional:
        return None
    if len(values) != 1:
        raise Rejected("missing or duplicate wheel metadata field")
    return str(values[0])


def _wheel(row: dict, raw: bytes, remaining: int, parser) -> tuple[list, str | None, int]:
    """Check a narrow purelib wheel and its entire RECORD, never install or import it."""
    _zip_preflight(raw)
    name, version, build, tags = parser.parse_wheel_filename(row["filename"])
    if (name != row["name"] or str(version) != row["version"] or build
            or any(tag.abi != "none" or tag.platform != "any"
                   or tag.interpreter not in ("py3", "py311") for tag in tags)):
        raise Rejected("native/unsupported wheel tags need separate approved builder validation")
    expected = row["name"].replace("-", "_") + "-" + row["version"] + ".dist-info"
    contents, entries = {}, {}
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        infos = wheel.infolist()
        expanded = sum(info.file_size for info in infos)
        if expanded > min(MAX_PROOF, remaining):
            raise Rejected("wheel expanded byte limit exceeded")
        for info in infos:
            _wheel_path(info.orig_filename)
            mode = info.external_attr >> 16
            kind = stat.S_IFMT(mode)
            canonical = info.filename.removesuffix("/")
            if (info.filename != info.orig_filename or canonical in entries or info.flag_bits & ~0x800
                    or kind not in (0, stat.S_IFREG, stat.S_IFDIR) or mode & 0o7000
                    or (kind and info.is_dir() != (kind == stat.S_IFDIR))
                    or (info.is_dir() and info.file_size)):
                raise Rejected("unsafe/duplicate wheel member")
            root = info.filename.split("/")[0]
            if root.endswith(".dist-info") and root != expected:
                raise Rejected("foreign wheel metadata directory")
            entries[canonical] = info.is_dir()
            with wheel.open(info) as stream:
                data = stream.read(artifacts.MAX_FILE + 1)
            if len(data) != info.file_size:
                raise Rejected("wheel content length mismatch")
            if not info.is_dir():
                contents[info.filename] = data
    for path in entries:
        parts = path.split("/")
        if any(entries.get("/".join(parts[:index])) is False for index in range(1, len(parts))):
            raise Rejected("wheel file/directory collision")
    metadata_path, wheel_path, record_path = (expected + "/" + name for name in ("METADATA", "WHEEL", "RECORD"))
    if not {metadata_path, wheel_path, record_path} <= contents.keys():
        raise Rejected("wheel metadata/record missing")
    if len(contents[record_path]) > MAX_METADATA:
        raise Rejected("wheel RECORD exceeds metadata limit")
    record = csv.reader(io.StringIO(contents[record_path].decode("utf-8"), newline=""))
    seen = set()
    for entry in record:
        if len(seen) >= 4096 or len(entry) != 3 or entry[0] in seen or entry[0] not in contents:
            raise Rejected("invalid/duplicate wheel RECORD entry")
        path, digest, size = entry
        seen.add(path)
        expected_hash = "sha256=" + base64.urlsafe_b64encode(
            hashlib.sha256(contents[path]).digest()).decode("ascii").rstrip("=")
        if ((path == record_path and (digest or size))
                or (path != record_path and (digest != expected_hash or size != str(len(contents[path]))))):
            raise Rejected("wheel RECORD hash/size mismatch")
    if seen != contents.keys():
        raise Rejected("wheel RECORD inventory incomplete")
    metadata, wheel_metadata = _headers(contents[metadata_path]), _headers(contents[wheel_path])
    if (_single(metadata, "Metadata-Version") != "2.1"
            or parser.canonicalize_name(_single(metadata, "Name")) != row["name"]
            or _single(metadata, "Version") != row["version"] or metadata.get_all("Dynamic", [])
            or _single(wheel_metadata, "Wheel-Version") != "1.0"
            or _single(wheel_metadata, "Root-Is-Purelib") != "true"
            or _single(wheel_metadata, "Build", optional=True) is not None):
        raise Rejected("unsupported or mismatched wheel identity")
    declared_tags = set()
    for tag in wheel_metadata.get_all("Tag", []):
        declared_tags.update(parser.parse_tag(str(tag)))
    if declared_tags != tags:
        raise Rejected("wheel metadata tags differ from filename")
    requirements = metadata.get_all("Requires-Dist", [])
    if len(requirements) > 256:
        raise Rejected("wheel dependency count exceeded")
    parsed = [_requirement(str(value), parser) for value in requirements]
    python = _single(metadata, "Requires-Python", optional=True)
    if python is not None:
        parser.SpecifierSet(python)
    return parsed, python, expanded


def _requirement(value: str, parser):
    """Use trusted PEP508 parsing; unsupported URL/extra/conditional semantics never default away."""
    if len(value) > 1024:
        raise Rejected("dependency declaration too long")
    requirement = parser.Requirement(value)
    if requirement.url is not None or requirement.extras or requirement.marker is not None:
        raise Rejected("URL/extra/conditional dependencies require a separately approved target resolver")
    return requirement


def _parser():
    """Require trusted platform packaging support; never install a missing parser."""
    try:
        from packaging.requirements import Requirement
        from packaging.specifiers import SpecifierSet
        from packaging.tags import parse_tag
        from packaging.utils import canonicalize_name, parse_wheel_filename
        from packaging.version import Version
    except ImportError as exc:
        raise Rejected("trusted packaging parser prerequisite unavailable") from exc
    from types import SimpleNamespace

    return SimpleNamespace(Requirement=Requirement, SpecifierSet=SpecifierSet, parse_tag=parse_tag,
                           canonicalize_name=canonicalize_name, parse_wheel_filename=parse_wheel_filename,
                           Version=Version)


def validate_build_inputs(repository: str, manifest: bytes, source_archive: bytes, requirements_lock: bytes,
                          wheels: dict[str, bytes], commit_object: bytes, tree_objects: dict[str, bytes],
                          *, policy: BuildInputPolicy = BuildInputPolicy()) -> BuildInputReport:
    """Verify an approved candidate only; all real builder/runtime/authority paths remain absent."""
    if type(policy) is not BuildInputPolicy or not policy.enabled:
        raise Rejected("offline build input verifier disabled")
    if any(value is None for value in (policy.approved_manifest_sha256, policy.approved_repository,
                                      policy.approved_source_commit, policy.approved_source_proof_sha256)):
        raise Rejected("independent repository/commit/manifest/source-proof approvals required")
    snapshot = _proof_inputs(repository, commit_object, tree_objects)
    if repository != policy.approved_repository:
        raise Rejected("repository identity not privately approved")
    proof = source_proof_digest(repository, commit_object, snapshot, source_archive)
    if proof != policy.approved_source_proof_sha256:
        raise Rejected("source proof candidate not privately approved")
    inventory = wheels.copy() if type(wheels) is dict else wheels
    validated = artifacts.validate_inputs(manifest, source_archive, requirements_lock, inventory,
                                         policy=artifacts.ValidationPolicy(True, policy.approved_manifest_sha256))
    document = artifacts._manifest(manifest)
    if document["source_commit"] != policy.approved_source_commit:
        raise Rejected("source commit not privately approved")
    parser, graph, constraints, expanded, checked = _parser(), {}, [], 0, 0
    try:
        source = _source(commit_object, snapshot, source_archive, document["source_commit"])
        versions = {row["name"]: parser.Version(row["version"]) for row in document["wheels"]}
        for row in document["wheels"]:
            dependencies, python, size = _wheel(row, inventory[row["filename"]],
                                               artifacts.MAX_WHEEL_TOTAL - expanded, parser)
            graph[row["name"]] = dependencies
            checked += len(dependencies)
            expanded += size
            if python is not None:
                constraints.append(row["name"] + ":" + python)
        roots = []
        for line in source["core/requirements.txt"].decode("utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                if len(roots) >= 256:
                    raise Rejected("source dependency root limit exceeded")
                roots.append(_requirement(re.split(r"\s+#", stripped, maxsplit=1)[0], parser))
        if not roots or len(roots) > 256:
            raise Rejected("bounded nonempty source dependency roots required")
        checked += len(roots)
        for requirement in roots + [item for group in graph.values() for item in group]:
            name = parser.canonicalize_name(requirement.name)
            if name not in versions or versions[name] not in requirement.specifier:
                raise Rejected("declared dependency missing or incompatible with pinned wheel inventory")
        pending, reachable = [parser.canonicalize_name(item.name) for item in roots], set()
        while pending:
            name = pending.pop()
            if name not in reachable:
                reachable.add(name)
                pending.extend(parser.canonicalize_name(item.name) for item in graph[name])
        if reachable != versions.keys():
            raise Rejected("wheel inventory contains unreachable/unrequested packages")
    except Rejected:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError, IndexError, KeyError,
            struct.error, csv.Error, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as exc:
        raise Rejected("malformed or unsupported offline build inputs") from exc
    return BuildInputReport(validated.manifest_sha256, proof, document["source_commit"],
                            validated.source_files, validated.wheel_count, checked, tuple(sorted(constraints)))
