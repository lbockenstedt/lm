"""Entirely synthetic Git/tar/wheel correspondence; no extraction, imports or execution."""

import base64
import csv
import hashlib
import io
import json
import stat
import struct
import tarfile
import zipfile
from dataclasses import replace

import pytest

from developer.sandbox import build_inputs as gate
from developer.sandbox.artifacts import ArtifactValidationError as Rejected


def digest(raw):
    """Hash synthetic candidate bytes independently of its parser."""
    return hashlib.sha256(raw).hexdigest()


def git_oid(kind, raw, width):
    """Construct standard Git object IDs without running Git or repository code."""
    framed = kind + b" " + str(len(raw)).encode() + b"\0" + raw
    return hashlib.sha1(framed, usedforsecurity=False).hexdigest() if width == 40 else digest(framed)


def git_objects(files, modes, width):
    """Construct canonical nested raw trees and one unsigned synthetic commit."""
    nested, trees = {}, {}
    for path, data in files.items():
        node = nested
        parts = path.split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = (modes.get(path, 0o644), data)

    def tree(node):
        """Emit Git's directory-aware name order, including all parent trees."""
        entries = []
        for name, value in node.items():
            if isinstance(value, dict):
                mode, oid = b"40000", tree(value)
            else:
                permissions, data = value
                mode = b"100755" if permissions == 0o755 else b"100644"
                oid = git_oid(b"blob", data, width)
            order = name.encode() + (b"/" if mode == b"40000" else b"")
            entries.append((order, mode + b" " + name.encode() + b"\0" + bytes.fromhex(oid)))
        raw = b"".join(entry for _order, entry in sorted(entries))
        oid = git_oid(b"tree", raw, width)
        trees[oid] = raw
        return oid

    root = tree(nested)
    commit = (f"tree {root}\nauthor Fixture <fixture@invalid.example> 0 +0000\n"
              "committer Fixture <fixture@invalid.example> 0 +0000\n\nSynthetic only\n").encode()
    return git_oid(b"commit", commit, width), commit, trees


def source_tar(files, modes, directories=()):
    """Create bounded source bytes; never extract the archive."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path in directories:
            member = tarfile.TarInfo(path)
            member.type, member.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(member)
        for path, data in files.items():
            member = tarfile.TarInfo(path)
            member.mode, member.size = modes.get(path, 0o644), len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def pure_wheel(name="demo-package", version="1.2.3", dependencies=(), *,
               metadata_extra="", wheel_extra="", extra=(), omit_record=False,
               corrupt_record=False, compression=zipfile.ZIP_STORED, tag="py3-none-any"):
    """Produce exact RECORDs around fatal synthetic payloads, not importable test dependencies."""
    package = name.replace("-", "_")
    root = f"{package}-{version}.dist-info/"
    members = [
        (f"{package}/__init__.py", b"raise RuntimeError('must never import wheel payload')\n", stat.S_IFREG | 0o644),
        (root + "METADATA", (f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
                            + "".join(f"Requires-Dist: {item}\n" for item in dependencies)
                            + metadata_extra + "\n").encode(), stat.S_IFREG | 0o644),
        (root + "WHEEL", (f"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: {tag}\n"
                         + wheel_extra + "\n").encode(), stat.S_IFREG | 0o644),
    ] + list(extra)
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for path, data, _mode in members:
        if not path.endswith("/"):
            hashed = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            writer.writerow((path, "sha256=" + hashed, str(len(data))))
    writer.writerow((root + "RECORD", "", ""))
    if not omit_record:
        data = record.getvalue().encode()
        if corrupt_record:
            data = data.replace(b"sha256=", b"sha512=", 1)
        members.append((root + "RECORD", data, stat.S_IFREG | 0o644))
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=compression) as archive:
        for path, data, mode in members:
            info = zipfile.ZipInfo(path)
            info.create_system, info.external_attr, info.compress_type = 3, mode << 16, compression
            archive.writestr(info, data)
    return f"{package}-{version}-{tag}.whl", output.getvalue()


def candidate(*, roots=b"demo-package>=1,<2\n", wheels=None, width=40, modes=None):
    """Build a fully approvedable candidate with genuine byte/mode membership."""
    files = {"core/src/main.py": b"raise RuntimeError('must never execute source')\n",
             "core/requirements.txt": roots, "WebUI/index.html": b"<html>synthetic</html>\n"}
    modes = {} if modes is None else modes
    oid, commit, trees = git_objects(files, modes, width)
    return {"repository": "github.com/synthetic/developer-fixture", "oid": oid, "commit": commit,
            "trees": trees, "files": files, "modes": modes,
            "source": source_tar(files, modes, ("core", "core/src", "WebUI")),
            "wheels": dict([pure_wheel()] if wheels is None else wheels)}


def approved_call(bundle, *, policy_changes=None):
    """Approval is an explicit test operator action, including structurally invalid candidates."""
    inventory = []
    for filename, raw in bundle["wheels"].items():
        name, version = filename.removesuffix(".whl").split("-")[:2]
        inventory.append({"name": name.replace("_", "-"), "version": version,
                          "filename": filename, "sha256": digest(raw)})
    lock = "".join(f'{row["name"]}=={row["version"]} --hash=sha256:{row["sha256"]}\n'
                   for row in inventory).encode()
    manifest = json.dumps({"schema_version": 1, "source_commit": bundle["oid"],
                           "base_image_digest": "sha256:" + "b" * 64, "recipe_sha256": "c" * 64,
                           "python_version": "3.11", "platform": "linux/amd64",
                           "source_archive_sha256": digest(bundle["source"]),
                           "requirements_lock_sha256": digest(lock), "wheels": inventory}).encode()
    policy = gate.BuildInputPolicy(True, digest(manifest), bundle["repository"], bundle["oid"],
                                   gate.source_proof_digest(bundle["repository"], bundle["commit"],
                                                            bundle["trees"], bundle["source"]))
    if policy_changes:
        policy = replace(policy, **policy_changes)
    return gate.validate_build_inputs(bundle["repository"], manifest, bundle["source"], lock,
                                      bundle["wheels"], bundle["commit"], bundle["trees"], policy=policy)


def test_disabled_before_inputs_or_packaging_are_touched(monkeypatch):
    """Neither hostile objects nor branch content can opt in or trigger parsing."""
    def forbidden():
        """Fail if a trusted dependency is consulted while disabled."""
        raise AssertionError("parser reached")
    monkeypatch.setattr(gate, "_parser", forbidden)
    with pytest.raises(Rejected, match="disabled"):
        gate.validate_build_inputs(*(object() for _ in range(7)))
    with pytest.raises(Rejected, match="approvals required"):
        gate.validate_build_inputs(*(object() for _ in range(7)), policy=gate.BuildInputPolicy(True))


def test_nonimmutable_repository_rejected_before_comparison():
    """Private opt-in does not invoke methods on non-string candidate identities."""
    class Hostile:
        """An invalid caller value with an observable comparison hook."""
        def __ne__(self, other):
            """Fail if candidate comparison runs before its exact type guard."""
            raise AssertionError("candidate method executed")
    policy = gate.BuildInputPolicy(True, "a" * 64, "synthetic", "b" * 40, "c" * 64)
    with pytest.raises(Rejected, match="immutable Git proof"):
        gate.validate_build_inputs(Hostile(), b"x", b"x", b"x", {}, b"x", {}, policy=policy)


@pytest.mark.parametrize("width", [40, 64])
@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_exact_git_candidate_and_pure_closure_remain_unready(width, compression):
    """SHA1/SHA256 trees, modes and bytes pass without executing either fatal payload."""
    bundle = candidate(width=width, modes={"core/src/main.py": 0o755},
                       wheels=[pure_wheel(compression=compression,
                                          metadata_extra="Requires-Python: >=3.11\n")])
    report = approved_call(bundle)
    assert report.source_files == 3 and report.wheel_count == 1 and report.requirements_checked == 1
    assert report.python_constraints == ("demo-package:>=3.11",)
    assert report.execution_authorized is False
    assert "isolated_builder_not_implemented" in report.activation_blockers


@pytest.mark.parametrize("field,value", [
    ("approved_repository", None), ("approved_source_commit", None),
    ("approved_manifest_sha256", None), ("approved_source_proof_sha256", None),
    ("approved_repository", "github.com/synthetic/other"),
    ("approved_source_commit", "0" * 40), ("approved_manifest_sha256", "0" * 64),
    ("approved_source_proof_sha256", "0" * 64),
])
def test_independent_private_approvals_cannot_be_substituted(field, value):
    """Self-hashed branch inputs never grant authority for another candidate."""
    with pytest.raises(Rejected):
        approved_call(candidate(), policy_changes={field: value})


@pytest.mark.parametrize("change", ["bytes", "mode", "directory", "missing_tree", "tree_hash", "commit_hash"])
def test_git_proof_rejects_correspondence_breaks_even_with_candidate_approval(change):
    """Trusted SHA256 approval does not bypass full root-to-member Git correspondence."""
    bundle = candidate()
    if change in ("bytes", "mode", "directory"):
        files, modes = bundle["files"].copy(), {}
        if change == "bytes":
            files["core/src/main.py"] += b"# changed\n"
        elif change == "mode":
            modes["core/src/main.py"] = 0o755
        bundle["source"] = source_tar(files, modes, ("core/src/nonexistent",) if change == "directory" else ())
    elif change == "missing_tree":
        bundle["trees"].pop(next(iter(bundle["trees"])))
    elif change == "tree_hash":
        key = next(iter(bundle["trees"]))
        bundle["trees"][key] += b"bad"
    else:
        bundle["commit"] += b"changed"
    with pytest.raises(Rejected, match="Git|commit object|source bytes"):
        approved_call(bundle)


@pytest.mark.parametrize("raw", [
    b"100644 a\0" + b"\0" * 20 + b"100644 a\0" + b"\0" * 20,
    b"100644 z\0" + b"\0" * 20 + b"100644 a\0" + b"\0" * 20,
    b"100644 ../escape\0" + b"\0" * 20,
    b"0100644 bad\0" + b"\0" * 20,
    b"100644 truncated\0",
])
def test_all_provided_tree_objects_require_canonical_metadata(raw):
    """Even unused proof objects cannot smuggle unsupported tree structures."""
    bundle = candidate()
    bundle["trees"][git_oid(b"tree", raw, 40)] = raw
    with pytest.raises(Rejected, match="Git tree"):
        approved_call(bundle)


def test_unsupported_signed_commit_is_rejected_not_normalized():
    """A signature-shaped header is not silently treated as origin/signature verification."""
    bundle = candidate()
    bundle["commit"] = bundle["commit"].replace(b"\n\n", b"\ngpgsig unsupported\n\n", 1)
    bundle["oid"] = git_oid(b"commit", bundle["commit"], 40)
    with pytest.raises(Rejected, match="commit metadata"):
        approved_call(bundle)


@pytest.mark.parametrize("requirement", [
    "other>=1", "demo-package<1", "demo-package[test]>=1",
    "demo-package; python_version >= '3.11'",
    "demo-package @ https://invalid.example/package.whl", "not valid !!!",
])
@pytest.mark.parametrize("location", ["root", "wheel"])
def test_missing_incompatible_and_unsupported_dependencies_reject(requirement, location):
    """Unsupported target semantics never disappear or accidentally become a complete graph."""
    bundle = (candidate(roots=(requirement + "\n").encode()) if location == "root"
              else candidate(wheels=[pure_wheel(dependencies=[requirement])]))
    with pytest.raises(Rejected):
        approved_call(bundle)


def test_closed_cycle_and_transitive_inventory_are_checked():
    """An exact reachable dependency graph passes; extra unrequested packages do not."""
    wheels = [pure_wheel(dependencies=["other>=1,<2"]),
              pure_wheel("other", dependencies=["demo-package>=1,<2"])]
    assert approved_call(candidate(wheels=wheels)).requirements_checked == 3
    with pytest.raises(Rejected, match="unreachable"):
        approved_call(candidate(wheels=[pure_wheel(), pure_wheel("other")]))


@pytest.mark.parametrize("path,mode", [
    ("demo_package/start.pth", stat.S_IFREG | 0o644),
    ("demo_package/native.so", stat.S_IFREG | 0o644),
    ("demo_package-1.2.3.data/purelib/code.py", stat.S_IFREG | 0o644),
    ("demo_package/link.py", stat.S_IFLNK | 0o777),
    ("demo_package/privileged.py", stat.S_IFREG | 0o4755),
    ("../escape.py", stat.S_IFREG | 0o644),
    ("foreign-1.0.dist-info/METADATA", stat.S_IFREG | 0o644),
])
def test_unsafe_wheel_paths_and_modes_reject(path, mode):
    """Hash approval and RECORD integrity cannot authorize installer escapes or startup hooks."""
    with pytest.raises(Rejected):
        approved_call(candidate(wheels=[pure_wheel(extra=[(path, b"x", mode)])]))


@pytest.mark.parametrize("extra", [
    [("demo_package/", b"", stat.S_IFDIR | 0o755), ("demo_package/", b"", stat.S_IFDIR | 0o755)],
    [("demo_package", b"file", stat.S_IFREG | 0o644), ("demo_package/", b"", stat.S_IFDIR | 0o755)],
    [("demo_package/", b"", stat.S_IFDIR | 0o755), ("demo_package", b"file", stat.S_IFREG | 0o644)],
])
def test_canonical_directory_aliases_and_parent_collisions_reject(extra):
    """A trailing slash cannot overwrite a previously checked file/directory classification."""
    if extra[0][0] == extra[1][0]:
        with pytest.warns(UserWarning, match="Duplicate name"):
            wheel = pure_wheel(extra=extra)
    else:
        wheel = pure_wheel(extra=extra)
    with pytest.raises(Rejected, match="duplicate|collision"):
        approved_call(candidate(wheels=[wheel]))


@pytest.mark.parametrize("path,data,mode", [
    ("demo_package/hidden/", b"hidden", stat.S_IFDIR | 0o755),
    ("demo_package/not_a_directory", b"", stat.S_IFDIR | 0o755),
    ("demo_package/not_a_file/", b"", stat.S_IFREG | 0o644),
])
def test_directory_payload_and_mismatched_file_types_reject(path, data, mode):
    """Directory classification cannot hide unchecked content or contradictory Unix metadata."""
    with pytest.raises(Rejected, match="unsafe"):
        approved_call(candidate(wheels=[pure_wheel(extra=[(path, data, mode)])]))


def test_empty_directory_content_is_validated_and_allowed():
    """Ordinary explicit package directories remain supported with exact empty content."""
    assert approved_call(candidate(wheels=[pure_wheel(
        extra=[("demo_package/", b"", stat.S_IFDIR | 0o755)])])).wheel_count == 1


@pytest.mark.parametrize("options", [
    {"omit_record": True}, {"corrupt_record": True},
    {"metadata_extra": "Name: duplicate\n"},
    {"metadata_extra": "Dynamic: Requires-Dist\n"},
    {"metadata_extra": "Requires-Python: invalid\n"},
    {"wheel_extra": "Root-Is-Purelib: false\n"},
    {"wheel_extra": "Tag: cp311-cp311-linux_x86_64\n"},
    {"tag": "cp311-cp311-linux_x86_64"},
])
def test_record_and_metadata_declarations_cannot_be_ambiguous(options):
    """Exact identities, record content and supported tags are checked independently."""
    with pytest.raises(Rejected):
        approved_call(candidate(wheels=[pure_wheel(**options)]))


@pytest.mark.parametrize("mutation", ["comment", "leading", "trailing", "local_crc", "count", "extra", "member_disk"])
def test_zip_preflight_rejects_hidden_or_disagreeing_metadata(mutation):
    """Reject ambiguous containers before the general ZIP reader allocates or inflates members."""
    filename, original = pure_wheel()
    raw = bytearray(original)
    if mutation == "comment":
        raw[-2:] = struct.pack("<H", 1)
        raw += b"x"
    elif mutation == "leading":
        raw = b"hidden" + raw
    elif mutation == "trailing":
        raw += b"hidden"
    elif mutation == "local_crc":
        raw[14] ^= 1
    elif mutation == "count":
        raw[-12:-10] = struct.pack("<H", 4097)
    elif mutation == "member_disk":
        central = raw.index(b"PK\x01\x02")
        raw[central + 34:central + 36] = struct.pack("<H", 1)
    else:
        raw[28:30] = struct.pack("<H", 1)
    with pytest.raises(Rejected, match="ZIP|wheel"):
        approved_call(candidate(wheels=[(filename, bytes(raw))]))


def test_member_inflation_and_metadata_budgets_fail_explicitly():
    """A compact compressed input cannot bypass declared expansion/metadata resource caps."""
    wheel = pure_wheel(extra=[("demo_package/bomb.py", b"x" * (2 * 1024 * 1024 + 1),
                              stat.S_IFREG | 0o644)], compression=zipfile.ZIP_DEFLATED)
    with pytest.raises(Rejected, match="ZIP metadata"):
        approved_call(candidate(wheels=[wheel]))
    with pytest.raises(Rejected, match="metadata exceeds"):
        approved_call(candidate(wheels=[pure_wheel(metadata_extra="Description: " + "x" * 65536)]))


def test_source_root_count_is_bounded_before_parsing_all_lines(monkeypatch):
    """Large source files cannot demand unbounded repeated PEP508 parsing."""
    original, calls = gate._requirement, []
    def counted(value, parser):
        """Count only real declarations traversed by the public verifier."""
        calls.append(value)
        return original(value, parser)
    monkeypatch.setattr(gate, "_requirement", counted)
    with pytest.raises(Rejected, match="root limit"):
        approved_call(candidate(roots=b"demo-package>=1\n" * 1000))
    assert len(calls) == 256


def test_missing_trusted_packaging_is_unavailable_without_install(monkeypatch):
    """The prerequisite error stays explicit rather than creating a success-shaped receipt."""
    import builtins
    original = builtins.__import__
    def unavailable(name, *args, **kwargs):
        """Simulate a missing parser without changing manifests or installing dependencies."""
        if name.startswith("packaging"):
            raise ImportError("synthetic missing prerequisite")
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", unavailable)
    with pytest.raises(Rejected, match="prerequisite unavailable"):
        approved_call(candidate())
