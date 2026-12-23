"""Synthetic static artifact validation; no image build, branch import or install."""

import hashlib
import io
import json
import tarfile
import zipfile

import pytest

from developer.sandbox import artifacts
from developer.sandbox.artifacts import (
    ArtifactValidationError,
    ValidationPolicy,
    validate_inputs,
)

COMMIT = "a" * 40
WHEEL_NAME = "demo_package-1.2.3-py3-none-any.whl"
SOURCES = {
    "core/src/main.py": b"raise RuntimeError('branch code must never execute')\n",
    "core/requirements.txt": b"demo-package>=1,<2\n",
    "WebUI/index.html": b"<html>synthetic fixture</html>\n",
}


def digest(raw):
    """Hash only synthetic fixture bytes."""
    return hashlib.sha256(raw).hexdigest()


def source_archive(files=None, extra=(), *, format=tarfile.USTAR_FORMAT, comment=None):
    """Produce in-memory source tar fixtures, never extract files."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=format,
                      pax_headers={} if comment is None else {"comment": comment}) as archive:
        for name, content in (SOURCES if files is None else files).items():
            member = tarfile.TarInfo(name)
            member.mode, member.size = 0o644, len(content)
            archive.addfile(member, io.BytesIO(content))
        for member in extra:
            archive.addfile(member)
    return stream.getvalue()


def inputs(source=None):
    """Create one approved declarative lock/wheel manifest with entirely synthetic content."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as wheel:
        wheel.writestr("demo_package-1.2.3.dist-info/METADATA",
                       "Metadata-Version: 2.1\nName: demo-package\nVersion: 1.2.3\n")
        wheel.writestr("demo_package-1.2.3.dist-info/WHEEL",
                       "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    wheels = {WHEEL_NAME: stream.getvalue()}
    lock = f"demo-package==1.2.3 --hash=sha256:{digest(wheels[WHEEL_NAME])}\n".encode()
    source = source_archive() if source is None else source
    document = {
        "schema_version": 1, "source_commit": COMMIT,
        "base_image_digest": "sha256:" + "b" * 64, "recipe_sha256": "c" * 64,
        "python_version": "3.11", "platform": "linux/amd64",
        "source_archive_sha256": digest(source), "requirements_lock_sha256": digest(lock),
        "wheels": [{"name": "demo-package", "version": "1.2.3", "filename": WHEEL_NAME,
                    "sha256": digest(wheels[WHEEL_NAME])}],
    }
    return document, source, lock, wheels


def validate(fixture, *, mutate=None):
    """Approve the exact synthetic manifest out of band, including negative test cases."""
    document, source, lock, wheels = fixture
    if mutate:
        mutate(document)
    raw = json.dumps(document).encode()
    return validate_inputs(raw, source, lock, wheels,
                           policy=ValidationPolicy(True, digest(raw)))


def test_artifact_validator_default_disabled_even_for_approved_input():
    """Input cannot enable the validator or implicitly obtain operator approval."""
    document, source, lock, wheels = inputs()
    raw = json.dumps(document).encode()
    with pytest.raises(ArtifactValidationError, match="disabled"):
        validate_inputs(raw, source, lock, wheels)
    with pytest.raises(ArtifactValidationError, match="disabled"):
        validate_inputs(raw, source, lock, wheels, policy=ValidationPolicy(False, digest(raw)))
    with pytest.raises(ArtifactValidationError, match="approval required"):
        validate_inputs(raw, source, lock, wheels, policy=ValidationPolicy(True))
    with pytest.raises(ArtifactValidationError, match="not approved"):
        validate_inputs(raw, source, lock, wheels, policy=ValidationPolicy(True, "0" * 64))


def test_artifact_validator_static_receipt_does_not_execute_source():
    """Source containing a fatal import is inspected only as immutable archive bytes."""
    report = validate(inputs())
    assert report.source_files == len(SOURCES)
    assert report.source_bytes == sum(map(len, SOURCES.values()))
    assert report.wheel_count == 1


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(enabled=True),
    lambda d: d.update(schema_version=True),
    lambda d: d.update(source_commit="../branch"),
    lambda d: d.update(base_image_digest="python:3.11-slim"),
    lambda d: d.update(recipe_sha256="C" * 64),
    lambda d: d.update(python_version="3.13"),
    lambda d: d.update(platform="darwin/arm64"),
    lambda d: d["wheels"][0].update(filename="../demo.whl"),
    lambda d: d["wheels"][0].update(filename="demo_package-1.2.3-py3-none-any.tar.gz"),
    lambda d: d["wheels"][0].update(version="1.2.3.post1"),
    lambda d: d["wheels"].append(d["wheels"][0].copy()),
])
def test_artifact_validator_rejects_unsupported_manifest_even_when_approved(mutation):
    """Operator approval does not bypass static schema or path restrictions."""
    with pytest.raises(ArtifactValidationError):
        validate(inputs(), mutate=mutation)


@pytest.mark.parametrize("raw", [
    b'{"schema_version":1,"schema_version":1}',
    b'{"schema_version":NaN}',
    b'{"schema_version":' + b"9" * 5000 + b"}",
    b"[" * 2000 + b"]" * 2000,
    b"\xff",
])
def test_artifact_validator_sanitizes_malformed_json(raw):
    """Duplicate keys, recursion/number bombs and invalid encoding reject explicitly."""
    _document, source, lock, wheels = inputs()
    with pytest.raises(ArtifactValidationError):
        validate_inputs(raw, source, lock, wheels,
                        policy=ValidationPolicy(True, digest(raw)))


@pytest.mark.parametrize("which", ["source", "lock", "wheel", "extra_wheel"])
def test_artifact_validator_checks_every_input_digest_and_inventory(which):
    """No changed artifact or undeclared wheel can pass the approved manifest."""
    document, source, lock, wheels = inputs()
    if which == "source":
        source += b"\0" * 512
    elif which == "lock":
        lock += b"# changed\n"
    elif which == "wheel":
        wheels[WHEEL_NAME] += b"changed"
    else:
        wheels["extra-1.0-py3-none-any.whl"] = b"synthetic"
    with pytest.raises(ArtifactValidationError, match="digest mismatch|declared inventory"):
        validate((document, source, lock, wheels))


@pytest.mark.parametrize("line", [
    "-r another.lock\n",
    "--index-url https://invalid.example\n",
    "-e ../source\n",
    "demo-package @ file:///tmp/package.whl\n",
    "demo-package>=1.2.3\n",
    "demo-package==1.2.3 --hash=sha256:" + "0" * 64 + "\n",
])
def test_artifact_validator_lock_is_exact_and_declarative(line):
    """Includes, URLs, installer flags and unpinned/unmatched packages are rejected."""
    document, source, _lock, wheels = inputs()
    lock = line.encode()
    document["requirements_lock_sha256"] = digest(lock)
    with pytest.raises(ArtifactValidationError, match="lock"):
        validate((document, source, lock, wheels))


@pytest.mark.parametrize("path", [
    "../escape", "/core/src/escape.py", "core/src/../../escape.py",
    "core//src/escape.py", "core/src/./escape.py", "core\\src\\escape.py",
    "core/src/.env", "core/src/keys.json", "core/src/.git/config",
    "core/data/runtime.json", "developer/runtime/execute.py",
])
def test_artifact_validator_rejects_traversal_hidden_state_and_non_source_roots(path):
    """Archive validation never permits host paths or shared runtime/config files."""
    with pytest.raises(ArtifactValidationError, match="path"):
        validate(inputs(source_archive({**SOURCES, path: b"synthetic"})))


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
                                  tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.GNUTYPE_SPARSE])
def test_artifact_validator_rejects_all_links_devices_and_sparse_types(kind):
    """Even in-root link targets and privileged node types are forbidden."""
    member = tarfile.TarInfo("core/src/unsafe")
    member.type, member.linkname = kind, "core/src/main.py"
    with pytest.raises(ArtifactValidationError):
        validate(inputs(source_archive(extra=[member])))


def test_artifact_validator_rejects_duplicates_and_file_parent_collisions():
    """Extraction order cannot change a previously validated path's meaning."""
    duplicate = tarfile.TarInfo("core/src/main.py")
    with pytest.raises(ArtifactValidationError, match="duplicate"):
        validate(inputs(source_archive(extra=[duplicate])))
    for files in (
        {**SOURCES, "core/src/a": b"file", "core/src/a/b.py": b"child"},
        {**SOURCES, "core/src/a/b.py": b"child", "core/src/a": b"file"},
    ):
        with pytest.raises(ArtifactValidationError, match="collision"):
            validate(inputs(source_archive(files)))


@pytest.mark.parametrize("mode", [0o4755, 0o2755, 0o1755])
def test_artifact_validator_rejects_privileged_file_modes(mode):
    """Source metadata must never install setuid/setgid/sticky privileges."""
    member = tarfile.TarInfo("core/src/privileged.py")
    member.mode = mode
    with pytest.raises(ArtifactValidationError, match="privileged"):
        validate(inputs(source_archive(extra=[member])))


def test_artifact_validator_checks_git_comment_but_does_not_attest_git_tree():
    """Optional Git archive comments must match the declared source commit."""
    validate(inputs(source_archive(format=tarfile.PAX_FORMAT, comment=COMMIT)))
    with pytest.raises(ArtifactValidationError, match="metadata"):
        validate(inputs(source_archive(format=tarfile.PAX_FORMAT, comment="d" * 40)))
    member = tarfile.TarInfo("core/src/extended.py")
    member.pax_headers = {"path": "core/src/extended.py"}
    with pytest.raises(ArtifactValidationError, match="metadata"):
        validate(inputs(source_archive(extra=[member], format=tarfile.PAX_FORMAT)))


def test_artifact_validator_requires_canonical_end_and_required_source():
    """Truncation/concatenation cannot hide payload beyond the inspected entries."""
    raw = source_archive()
    with pytest.raises(ArtifactValidationError, match="trailing payload"):
        validate(inputs(raw + b"X" * 512))
    with pytest.raises(ArtifactValidationError, match="end marker"):
        validate(inputs(raw[:3072]))
    with pytest.raises(ArtifactValidationError, match="required hub"):
        validate(inputs(source_archive({"core/src/main.py": b"synthetic"})))


def test_artifact_validator_enforces_exact_entry_and_member_size_limits():
    """Real above-limit metadata is rejected before reading/allocating file payload."""
    member = tarfile.TarInfo("core/src/large.py")
    member.size = artifacts.MAX_FILE + 1
    with pytest.raises(ArtifactValidationError, match="size limit"):
        validate(inputs(source_archive(extra=[member])))
    members = []
    for index in range(artifacts.MAX_SOURCE_ENTRIES - len(SOURCES) + 1):
        member = tarfile.TarInfo(f"core/src/dir{index}")
        member.type = tarfile.DIRTYPE
        members.append(member)
    with pytest.raises(ArtifactValidationError, match="entry limit"):
        validate(inputs(source_archive(extra=members)))


def test_artifact_validator_rejects_mutable_and_oversized_inputs():
    """Validation cannot approve a mutable buffer or unbounded artifact read."""
    document, source, lock, wheels = inputs()
    raw = json.dumps(document).encode()
    policy = ValidationPolicy(True, digest(raw))
    with pytest.raises(ArtifactValidationError, match="immutable bounded"):
        validate_inputs(raw, bytearray(source), lock, wheels, policy=policy)
    with pytest.raises(ArtifactValidationError, match="immutable bounded"):
        validate_inputs(raw, source, b"X" * (artifacts.MAX_MANIFEST + 1), wheels, policy=policy)
    wheels[WHEEL_NAME] = bytearray(wheels[WHEEL_NAME])
    with pytest.raises(ArtifactValidationError, match="immutable bounded wheel"):
        validate_inputs(raw, source, lock, wheels, policy=policy)


def test_artifact_validator_bounds_full_archive_and_wheel_blobs():
    """The exact archive bound passes while an extra block/wheel byte fails."""
    source = source_archive()
    source += b"\0" * (artifacts.MAX_ARCHIVE - len(source))
    assert validate(inputs(source)).source_files == 3
    with pytest.raises(ArtifactValidationError, match="immutable bounded"):
        validate(inputs(source + b"\0" * 512))
    document, source, lock, wheels = inputs()
    wheels[WHEEL_NAME] = b"X" * (artifacts.MAX_WHEEL + 1)
    with pytest.raises(ArtifactValidationError, match="immutable bounded wheel"):
        validate((document, source, lock, wheels))


def test_artifact_validator_sanitizes_truncated_gnu_sparse_extension():
    """Unsupported sparse parsing cannot escape as an internal indexing exception."""
    member = tarfile.TarInfo("core/src/sparse.py")
    member.type = tarfile.GNUTYPE_SPARSE
    header = bytearray(member.tobuf(format=tarfile.GNU_FORMAT))
    header[482] = 1
    checksum = sum(header[:148]) + 8 * 32 + sum(header[156:])
    header[148:156] = f"{checksum:06o}\0 ".encode()
    extension = bytearray(512)
    extension[504] = 1
    with pytest.raises(ArtifactValidationError):
        validate(inputs(bytes(header + extension)))
