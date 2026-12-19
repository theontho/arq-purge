"""Synthetic two-snapshot fixtures for compaction and destination verification."""

from __future__ import annotations

import json
import os
import shutil
import stat
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from arq_purge import rewriter, storage
from arq_purge.blobs import KeptPack, ObjectReader, PackConfig, PackWriter
from arq_purge.compare import EquivalenceResult, compare_with_source
from arq_purge.crypto import Arq7KeySet, compute_blob_identifier, encrypt_arqo
from arq_purge.errors import (
    ArqCryptoError,
    ArqFormatError,
    ArqInvalidPasswordError,
    ArqRuleError,
    ArqSafetyError,
    ArqUnsupportedRecordError,
    ArqVerificationError,
)
from arq_purge.format import (
    decode_record_object,
    decode_tree,
    encode_backup_config,
    encode_backup_folder,
    encode_backup_record,
    encode_tree,
    lz4_compress_arq,
    require_object,
)
from arq_purge.model import BackupConfig, BlobLoc, JsonObject, Node, Tree
from arq_purge.report import Progress, ProgressCallback, PurgeManifest, VerificationReport
from arq_purge.rewriter import (
    RewriteOptions,
    inspect_backup_set,
    rewrite_backup_set,
    rewrite_backup_set_detailed,
)
from arq_purge.rules import LogicalPath, RuleSet
from arq_purge.synthetic import (
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
)
from arq_purge.verify import check_fresh, filter_errors, read_inventory, verify_backup_set

RULES = RuleSet.from_patterns(["/base/one/data", "removed"])
APPLY = RewriteOptions(dry_run=False)
KEYS = Arq7KeySet(encryption_key=b"a" * 32, hmac_key=b"b" * 32, blob_id_salt=b"salt")
FOLDER = Path("plan/backupfolders/folder")
STANDALONE = Path("plan/cold/zz/acl")


def _location(loc: BlobLoc) -> JsonObject:
    return {
        "relativePath": loc.relative_path,
        "offset": loc.offset,
        "length": loc.length,
        "isPacked": loc.is_packed,
        "compressionType": 0,
        "stretchEncryptionKey": False,
        "blobIdentifier": loc.blob_identifier,
    }


def _fixture(root: Path, *, encrypted: bool = False, size: int = 8, leaf_size: int = 4) -> bytes:
    def put(path: Path, data: bytes) -> None:
        path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    keyset = KEYS if encrypted else None
    put(
        Path("plan/backupconfig.json"),
        encode_backup_config(
            {
                "computerName": "test",
                "backupName": "test",
                "isEncrypted": encrypted,
                "blobIdentifierType": 2,
                "additionalUnpackedBlobDirs": ["cold"],
            }
        ),
    )
    if keyset:
        put(Path("plan/encryptedkeyset.dat"), keyset.to_encrypted_bytes("test"))
    put(
        FOLDER / "backupfolder.json",
        encode_backup_folder({"localPath": "/base", "name": "folder"}, keyset),
    )
    put(Path("plan/keyset_history/a/b"), b"history")

    def store(path: Path, plaintext: bytes, *, packed: bool = True) -> BlobLoc:
        raw = encrypt_arqo(plaintext, keyset) if keyset else plaintext
        prefix = b"old" if packed else b""
        put(path, prefix + raw)
        return BlobLoc(
            compute_blob_identifier(plaintext, 2, KEYS.blob_id_salt if keyset else b""),
            packed,
            False,
            "/" + str(path),
            len(prefix),
            len(raw),
            False,
            0,
        )

    standalone = store(STANDALONE, b"acl", packed=False)
    payload = Path("plan/blobpacks/00/data.pack")
    data = store(payload, b"data")
    leaf = Node(item_size=leaf_size, data_blob_locs=(data,), acl_blob_loc=standalone)
    sub = store(Path("plan/treepacks/11/sub.pack"), encode_tree(Tree(3, (("data", leaf),))))
    directory = Node(
        is_tree=True,
        tree_blob_loc=sub,
        item_size=leaf_size,
        contained_files_count=1,
        xattrs_blob_locs=(data,),
    )
    tree = Tree(
        3,
        (
            ("one", directory),
            ("two", directory),
            ("dead", replace(directory, deleted=True)),
            ("removed", Node(deleted=True)),
        ),
    )
    loc = store(Path("plan/treepacks/11/root.pack"), encode_tree(tree))
    for i in range(2):
        record: JsonObject = {
            "version": 101,
            "backupPlanUUID": "plan",
            "backupFolderUUID": "folder",
            "creationDate": i,
            "isComplete": bool(i),
            "localPath": "/base",
            "node": {
                "isTree": True,
                "treeBlobLoc": _location(loc),
                "aclBlobLoc": _location(standalone),
                "dataBlobLocs": [_location(data)],
                "itemSize": size,
                "containedFilesCount": 2,
            },
            "backupRecordErrors": [
                {"localPath": "/base/removed/f"},
                {"relativePath": "one/data/x"},
                {"relativePath": "two/data"},
            ],
            "errorCount": 3,
        }
        put(
            FOLDER / f"backuprecords/00/{i}.backuprecord",
            encode_backup_record(record, keyset, extra_namespaces=frozenset({"cold"})),
        )
    return (root / payload).read_bytes()[3:]


@pytest.mark.parametrize("encrypted", [False, True])
def test_rewrite_dag(tmp_path: Path, *, encrypted: bool) -> None:
    source, out = tmp_path / "source", tmp_path / "output"
    raw = _fixture(source, encrypted=encrypted)
    password = "test" if encrypted else None
    summary = inspect_backup_set(source, "plan", password)
    assert summary.incomplete_records == summary.complete_records == 1
    dry = rewrite_backup_set(source, "plan", RULES, password=password, output_root=out)
    assert list(tmp_path.iterdir()) == [source]
    report = rewrite_backup_set(
        source, "plan", RULES, password=password, output_root=out, options=APPLY
    )
    assert report.verification
    assert report.verification.passed
    assert report.folders == dry.folders
    assert report.folders[0].logical_bytes_after == 8
    assert report.folders[0].errors_removed == 4
    assert report.folders[0].deleted_nodes_removed == 2
    assert [stat.removed_entries for stat in report.rule_hits] == [2, 2]
    assert report.pack_migration.tree_rewrite_cache_hits == 1
    assert report.pack_migration.tree_dedup_hits == 1
    assert report.pack_migration.output_trees_written == 3
    assert (out / "plan/keyset_history/a/b").read_bytes() == b"history"
    assert not (source / STANDALONE).samefile(out / STANDALONE)
    (pack,) = (out / "plan/blobpacks").rglob("*.pack")
    assert pack.read_bytes() == raw
    source.rename(tmp_path / "offline")
    assert verify_backup_set(out, "plan", password=password, rules=RULES).passed
    assert not verify_backup_set(
        out, "plan", password=password, rules=RuleSet.from_patterns(["data"])
    ).passed
    pack.write_bytes(raw + b"unreferenced")
    assert not verify_backup_set(out, "plan", password=password, strict_storage=True).passed
    # Arq-written sets legitimately contain dead pack bytes: measured, not fatal.
    lenient = verify_backup_set(out, "plan", password=password)
    assert lenient.passed
    assert lenient.unreferenced_pack_bytes == len(b"unreferenced")
    pack.write_bytes(raw)
    (out / "plan/cold/orphan").write_bytes(b"")
    assert verify_backup_set(out, "plan", password=password).orphan_files_found == 1
    assert verify_backup_set(out, "plan", password=password).passed
    assert not verify_backup_set(out, "plan", password=password, strict_storage=True).passed
    (out / "plan/cold/orphan").unlink()
    pack.write_bytes(bytes(len(raw)))
    assert not verify_backup_set(out, "plan", password=password).passed


def test_preflight_and_legacy_inventory(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "output"
    _fixture(source, encrypted=True)
    with pytest.raises(ArqInvalidPasswordError):
        rewrite_backup_set(source, "plan", RULES, password="wrong", output_root=out, options=APPLY)
    with pytest.raises(ArqRuleError):
        rewrite_backup_set(
            source,
            "plan",
            RuleSet.from_patterns(["/base"]),
            password="test",
            output_root=out,
            options=APPLY,
        )
    legacy = lz4_compress_arq(b'{"version":12}')
    # A plaintext record in an encrypted set is never trusted, not even to count it.
    (source / FOLDER / "backuprecords/00/0.backuprecord").write_bytes(legacy)
    with pytest.raises(ArqCryptoError, match="Unauthenticated plaintext"):
        inspect_backup_set(source, "plan", "test")
    (source / FOLDER / "backuprecords/00/0.backuprecord").write_bytes(encrypt_arqo(legacy, KEYS))
    assert inspect_backup_set(source, "plan", "test").unsupported_records == 1
    with pytest.raises(ArqUnsupportedRecordError):
        rewrite_backup_set(source, "plan", RULES, password="test", output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]
    rules = RuleSet.from_patterns([], drop_folder_uuids=["folder"])
    rewrite_backup_set(source, "plan", rules, password="test", output_root=out, options=APPLY)
    assert not (out / FOLDER).exists()


def test_cleanup_and_accounting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, out = tmp_path / "source", tmp_path / "output"
    _fixture(source, size=99)
    with pytest.raises(ArqFormatError, match="aggregate"):
        rewrite_backup_set(source, "plan", RuleSet(()))
    with pytest.raises(ArqFormatError, match="aggregate"):
        rewrite_backup_set(
            source,
            "plan",
            RuleSet(()),
            output_root=out,
            options=APPLY,
        )
    with pytest.raises(ArqFormatError, match="aggregate"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]

    def fail(*args: object, **kwargs: object) -> VerificationReport:
        raise ArqVerificationError("injected")

    monkeypatch.setattr(rewriter, "verify_backup_set", fail)
    with pytest.raises(ArqVerificationError):
        rewrite_backup_set(
            source, "plan", RULES, output_root=out, options=replace(APPLY, strict_accounting=False)
        )
    assert list(tmp_path.iterdir()) == [source]


def test_hardlinks_and_exclusive_publish(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "output"
    _fixture(source)
    rewrite_backup_set(
        source,
        "plan",
        RULES,
        output_root=out,
        options=replace(APPLY, pack_config=PackConfig(copy_mode="hardlink")),
    )
    assert (source / STANDALONE).samefile(out / STANDALONE)
    other = tmp_path / "other"
    staging = storage.create_private_staging_dir(other)
    other.mkdir()
    with pytest.raises(ArqSafetyError):
        storage.publish_staging_dir(staging, other)
    storage.cleanup_staging_dir(staging)
    assert other.is_dir()


def test_claims_and_rotation(tmp_path: Path) -> None:
    reader = ObjectReader(tmp_path, "plan", BackupConfig("test", "test", False, 2), None)
    loc = BlobLoc("id", True, False, "/plan/blobpacks/a.pack", 5, 5, False, 0)
    reader.claim(loc)
    with pytest.raises(ArqFormatError, match="Conflicting"):
        reader.claim(replace(loc, compression_type=1))
    reader.claim(replace(loc, offset=4))
    with pytest.raises(ArqFormatError, match="Overlapping"):
        reader.validate_ranges()
    writer = PackWriter(
        tmp_path,
        "plan",
        "largeblobpacks",
        PackConfig(large_pack_target_bytes=3, max_arq_restore_offset_or_length=5),
    )
    first, _, _ = writer.append(b"12")
    assert writer.append(b"3") == (first, 2, 1)
    second, _, _ = writer.append(b"4567")
    with pytest.raises(ArqFormatError, match="length"):
        writer.append(b"123456")
    writer.finalize()
    assert (tmp_path / first[1:]).read_bytes() == b"123"
    assert (tmp_path / second[1:]).read_bytes() == b"4567"


def test_malformed_error_paths_and_depth(tmp_path: Path) -> None:
    _fixture(tmp_path)
    with pytest.raises(ArqFormatError, match="depth"):
        rewrite_backup_set(tmp_path, "plan", RULES, options=RewriteOptions(max_tree_depth=0))
    record = tmp_path / FOLDER / "backuprecords/00/0.backuprecord"
    obj = decode_record_object(record.read_bytes())
    obj["backupRecordErrors"] = [{"message": "unsupported"}]
    obj["errorCount"] = 1
    record.write_bytes(encode_backup_record(obj, extra_namespaces=frozenset({"cold"})))
    with pytest.raises(ArqFormatError, match="supported path"):
        rewrite_backup_set(tmp_path, "plan", RULES)


def test_unsafe_source_fails_closed(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "output"
    _fixture(source)
    acl = source / STANDALONE
    acl.rename(tmp_path / "external")
    acl.symlink_to(tmp_path / "external")
    with pytest.raises(ArqSafetyError):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert not out.exists()
    assert not list(tmp_path.glob(".arq-staging-*"))
    with pytest.raises(ArqSafetyError):
        rewrite_backup_set(source, "../plan", RULES)


def test_regular_file_decoded_size_mismatch(tmp_path: Path) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    _fixture(source, size=10, leaf_size=5)
    with pytest.raises(ArqFormatError, match="Regular file decoded size mismatch"):
        rewrite_backup_set(
            source,
            "plan",
            RuleSet(()),
            output_root=output,
            options=APPLY,
        )
    assert not output.exists()
    for jobs in (1, 4):
        report = verify_backup_set(source, "plan", jobs=jobs)
        assert "Regular file decoded size mismatch" in report.errors


def test_mixed_case_error_root_prefix() -> None:
    obj: JsonObject = {
        "backupRecordErrors": [
            {"relativePath": "/users/MAC/cache/file"},
            {"localPath": "/Users/mac/keep", "relativePath": "/users/MAC/cache/file"},
        ]
    }
    root = LogicalPath.from_local_path("/Users/mac")
    patterns = ["/Users/mac/cache"]
    assert filter_errors(obj, root, RuleSet.from_patterns(patterns))[1] == 0
    insensitive = RuleSet.from_patterns(patterns, case_sensitive=False)
    warnings: set[str] = set()
    assert filter_errors(obj, root, insensitive, warnings=warnings) == (
        [{"localPath": "/Users/mac/keep", "relativePath": "/users/MAC/cache/file"}],
        1,
    )
    assert any("disagree" in warning for warning in warnings)


def test_preflight_unknown_drop_and_managed_hardlink(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    with pytest.raises(ArqRuleError, match="Unknown"):
        rewrite_backup_set(
            source,
            "plan",
            RuleSet.from_patterns([], drop_folder_uuids=["typo"]),
            output_root=out,
            options=APPLY,
        )
    options = replace(
        APPLY, allow_managed_source=True, pack_config=PackConfig(copy_mode="hardlink")
    )
    with pytest.raises(ArqSafetyError, match="Hardlinks"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=options)
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize("name", ["backupfolders.json", "backupplan.json"])
@pytest.mark.parametrize("encrypted", [False, True])
def test_stale_dropped_folder_metadata(tmp_path: Path, name: str, *, encrypted: bool) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source, encrypted=encrypted)
    password = "test" if encrypted else None
    metadata = source / "plan" / name
    rules = RuleSet.from_patterns([], drop_folder_uuids=["folder"])
    raw = b'{"ids":[{"FOLDER":"hidden"}]}'
    stale = encrypt_arqo(raw, KEYS) if encrypted else raw
    metadata.write_bytes(stale)
    with pytest.raises(ArqUnsupportedRecordError, match="dropped folder"):
        rewrite_backup_set(source, "plan", rules, password=password, output_root=out, options=APPLY)
    assert not out.exists()
    clean = b'{"ids":[]}'
    metadata.write_bytes(
        encrypt_arqo(clean, KEYS) if encrypted and name == "backupplan.json" else clean
    )
    rewrite_backup_set(source, "plan", rules, password=password, output_root=out, options=APPLY)
    (out / "plan" / name).write_bytes(stale)
    report = verify_backup_set(out, "plan", rules=rules, password=password)
    assert not report.passed
    assert any("dropped folder" in error for error in report.errors)


@pytest.mark.parametrize(
    "mutation", ["add", "edit", "remove", "folder", "config", "history", "staged"]
)
def test_inventory_change_before_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    record = source / FOLDER / "backuprecords/00/0.backuprecord"

    original_compare = compare_with_source

    def mutate(
        source_root: Path,
        target_root: Path,
        plan_uuid: str,
        rules: RuleSet,
        *,
        password: str | None = None,
        allow_managed_source: bool = False,
        progress: ProgressCallback | None = None,
        kept_packs: dict[str, KeptPack] | None = None,
        allow_removed: bool = False,
    ) -> EquivalenceResult:
        result = original_compare(
            source_root,
            target_root,
            plan_uuid,
            rules,
            password=password,
            allow_managed_source=allow_managed_source,
            progress=progress,
            kept_packs=kept_packs,
            allow_removed=allow_removed,
        )
        if mutation == "add":
            record.with_name("new.backuprecord").write_bytes(record.read_bytes())
        elif mutation == "edit":
            record.write_bytes(b"changed")
        elif mutation == "remove":
            record.unlink()
        elif mutation == "config":
            config = source / "plan/backupconfig.json"
            config.write_bytes(config.read_bytes())
        elif mutation == "history":
            (source / "plan/keyset_history/empty").mkdir()
        elif mutation == "staged":
            (target_root / STANDALONE).write_bytes(b"bad")
        else:
            (source / FOLDER.parent / "new").mkdir()
        return result

    monkeypatch.setattr(rewriter, "compare_with_source", mutate)
    with pytest.raises(
        ArqSafetyError,
        match="Staged output changed" if mutation == "staged" else "inventory changed",
    ):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


def test_source_pack_change_before_publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A live Arq agent pruning or rewriting a pack mid-run must block publication."""
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    original_compare = compare_with_source

    def touch_pack(
        source_root: Path,
        target_root: Path,
        plan_uuid: str,
        rules: RuleSet,
        *,
        password: str | None = None,
        allow_managed_source: bool = False,
        progress: ProgressCallback | None = None,
        kept_packs: dict[str, KeptPack] | None = None,
        allow_removed: bool = False,
    ) -> EquivalenceResult:
        result = original_compare(
            source_root,
            target_root,
            plan_uuid,
            rules,
            password=password,
            allow_managed_source=allow_managed_source,
            progress=progress,
            kept_packs=kept_packs,
            allow_removed=allow_removed,
        )
        pack = next((source / "plan" / "blobpacks").rglob("*.pack"))
        pack.write_bytes(pack.read_bytes())
        return result

    monkeypatch.setattr(rewriter, "compare_with_source", touch_pack)
    with pytest.raises(ArqSafetyError, match="Source object changed"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


def test_equivalence_check_catches_over_removal(tmp_path: Path) -> None:
    """An output missing a path the rules say to keep must fail source equivalence."""
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    # Same rules: exact equivalence holds.
    assert compare_with_source(source, out, "plan", RULES).records_compared == 2
    # Narrower rules claim /base/one/data should have survived: the check must refuse.
    narrower = RuleSet.from_patterns(["removed"])
    with pytest.raises(ArqVerificationError, match="Retained entries differ"):
        compare_with_source(source, out, "plan", narrower)


def test_record_declared_path_must_match_inventory(tmp_path: Path) -> None:
    _fixture(tmp_path)
    record = tmp_path / FOLDER / "backuprecords/00/0.backuprecord"
    obj = decode_record_object(record.read_bytes())
    obj["relativePath"] = f"/{FOLDER}/backuprecords/00/wrong.backuprecord"
    record.write_bytes(encode_backup_record(obj, extra_namespaces=frozenset({"cold"})))
    with pytest.raises(ArqUnsupportedRecordError, match="location"):
        rewrite_backup_set(tmp_path, "plan", RULES)
    assert not verify_backup_set(tmp_path, "plan").passed


def test_logical_symlink_migration(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    link = SyntheticFileSpec(
        data=b"../target", mode=stat.S_IFLNK | 0o777, xattrs=(b"xattr",), acl=b"acl"
    )
    root = SyntheticDirSpec(
        children=(
            ("kept", link),
            ("deleted", replace(link, deleted=True, data=b"../old")),
            ("excluded", replace(link, data=b"../secret", xattrs=(b"secret",))),
        )
    )
    snapshot = SyntheticSnapshotSpec(creation_date=1700000000, root=root)
    folder = SyntheticFolderSpec("folder", "/base", "base", (snapshot,))
    spec = SyntheticBackupSpec((folder,), is_encrypted=False, password=None)
    build_synthetic_backup(source, spec)
    rules = RuleSet.from_patterns(["excluded"])
    rewrite_backup_set(source, spec.plan_uuid, rules, output_root=out, options=APPLY)
    inventory = read_inventory(out, spec.plan_uuid, None)
    reader = ObjectReader(out, spec.plan_uuid, inventory.config, inventory.keyset)
    with closing(reader):
        (record,) = inventory.folders[0].records.values()
        loc = record.node.tree_blob_loc
        assert loc is not None
        children = dict(decode_tree(reader.plaintext(loc)).children)
        assert set(children) == {"kept", "deleted"}
        for name, target in (("kept", b"../target"), ("deleted", b"../old")):
            node = children[name]
            assert stat.S_ISLNK(node.mac_st_mode)
            assert node.deleted == (name == "deleted")
            assert [reader.plaintext(item) for item in node.data_blob_locs] == [target]
            assert [reader.plaintext(item) for item in node.xattrs_blob_locs] == [b"xattr"]
            assert node.acl_blob_loc is not None
            assert reader.plaintext(node.acl_blob_loc) == b"acl"


@pytest.mark.parametrize(
    "relative",
    [
        "packsets/",
        "bucketdata/",
        "buckets/",
        "computerinfo",
        "encryptionv2.dat",
        "chunker_version.dat",
        "temp",
        "largeblobpacks",
        "backupfolders/loose",
        "backupfolders/unknown/",
        "backupfolders/folder/extra/",
        "backupfolders/folder/loose.backuprecord",
        "backupfolders/folder/backuprecords/loose.backuprecord",
        "backupfolders/folder/backuprecords/00/extra/",
        "backupfolders/folder/backuprecords/00/unknown",
    ],
)
def test_inventory_rejects_unknown_entries(tmp_path: Path, relative: str) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    entry = source / "plan" / relative
    if relative.endswith("/"):
        entry.mkdir()
    else:
        entry.write_bytes(b"unknown")
    with pytest.raises(ArqUnsupportedRecordError) as error:
        rewrite_backup_set(source, "plan", RULES, options=APPLY, output_root=out)
    assert entry.name in str(error.value)
    assert any(entry.name in message for message in verify_backup_set(source, "plan").errors)
    assert not out.exists()


def _stored_bytes(root: Path) -> int:
    return sum(
        p.stat().st_size
        for name in (*storage.BLOB_NAMESPACES, "cold")
        for p in (root / "plan" / name).rglob("*")
        if p.is_file()
    )


def test_inventory_noise_and_storage_bytes(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _fixture(source)
    referenced = _stored_bytes(source)
    (source / "plan/blobpacks/orphan.pack").write_bytes(b"orphan")
    (source / "plan/cold/unreferenced").write_bytes(b"unreferenced")
    stored = _stored_bytes(source)
    assert stored > referenced
    for directory in (source / "plan", *(source / "plan").rglob("*")):
        if directory.is_dir():
            (directory / ".DS_Store").write_bytes(b"noise")
            (directory / "@eaDir").mkdir()
            (directory / "@eaDir/ignored.backuprecord").write_bytes(b"bad")
    (source / "plan/temp").mkdir()
    (source / "plan/temp/upload").write_bytes(b"upload")
    dry = rewrite_backup_set(source, "plan", RULES)
    applied = rewrite_backup_set(source, "plan", RULES, options=APPLY, output_root=out)
    for manifest in (dry, applied):
        assert manifest.source_stored_bytes == stored
        assert manifest.source_referenced_bytes == referenced
        stats = manifest.pack_migration
        assert manifest.output_stored_bytes == (
            stats.migrated_packed_bytes + stats.migrated_unpacked_bytes + stats.output_tree_bytes
        )
        assert PurgeManifest.from_json_str(manifest.to_json_str()) == manifest
    assert applied.output_stored_bytes == _stored_bytes(out)
    old = dry.to_json_object()
    for key in ("source_stored_bytes", "source_referenced_bytes", "output_stored_bytes"):
        del old[key]
    assert PurgeManifest.from_json_object(old) == replace(
        dry, source_stored_bytes=0, source_referenced_bytes=0, output_stored_bytes=0
    )
    assert not any(p.name in {"temp", ".DS_Store", "@eaDir"} for p in out.rglob("*"))
    (out / "plan/blobpacks/.DS_Store").write_bytes(b"ignored")
    (out / "plan/cold/@eaDir").mkdir()
    (out / "plan/cold/@eaDir/noise").write_bytes(b"ignored")
    (out / "plan/temp").mkdir()
    (out / "plan/temp/upload").write_bytes(b"ignored")
    assert verify_backup_set(out, "plan").passed


def test_object_reader_reuse_change_and_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = tmp_path / "plan/blobpacks/a.pack"
    pack.parent.mkdir(parents=True)
    pack.write_bytes(b"abcdef")
    opened: list[int] = []
    duplicate = os.dup

    def count_dup(fd: int) -> int:
        opened.append(duplicate(fd))
        return opened[-1]

    monkeypatch.setattr(os, "dup", count_dup)
    first = BlobLoc("a", True, False, "/plan/blobpacks/a.pack", 0, 3, False, 0)
    second = replace(first, offset=3, blob_identifier="b")
    reader = ObjectReader(tmp_path, "plan", BackupConfig("test", "test", False, 2), None)
    with closing(reader):
        assert reader.read(first)[0] == b"abc"
        assert reader.read(second)[0] == b"def"
        assert reader.read(first)[0] == b"abc"
        assert len(opened) == 1
        pack.write_bytes(b"changed")
        with pytest.raises(ArqSafetyError, match="changed"):
            reader.read(second)
    reader.close()
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(opened[0])


def test_object_reader_lru_rechecks_after_eviction(tmp_path: Path) -> None:
    packs = tmp_path / "plan/blobpacks"
    packs.mkdir(parents=True)
    loc = BlobLoc("id", True, False, "/plan/blobpacks/0.pack", 0, 1, False, 0)
    with closing(ObjectReader(tmp_path, "plan", BackupConfig("a", "b", False, 2), None)) as reader:
        for i in range(65):
            (packs / f"{i}.pack").write_bytes(b"x")
            reader.read(replace(loc, relative_path=f"/plan/blobpacks/{i}.pack"))
        assert len(reader._fds) == 64
        assert loc.relative_path not in reader._fds
        (packs / "0.pack").write_bytes(b"new")
        with pytest.raises(ArqSafetyError, match="changed"):
            reader.read(loc)


def test_many_shared_directories_across_snapshots(tmp_path: Path) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    shared = SyntheticDirSpec((("file", SyntheticFileSpec(b"keep")),))
    dirs = tuple((f"dir{i}", shared) for i in range(100))
    snapshots = tuple(
        SyntheticSnapshotSpec(
            1700000000 + i, SyntheticDirSpec((*dirs, (f"v{i}", SyntheticFileSpec(b"v"))))
        )
        for i in range(20)
    )
    folder = SyntheticFolderSpec("folder", "/base", "base", snapshots)
    built = build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    rules = RuleSet.from_patterns(["/base/dir1/file"])
    result = rewrite_backup_set_detailed(
        source,
        built.plan_uuid,
        rules,
        output_root=out,
        options=replace(APPLY, collect_removed_paths=True),
    )
    manifest = result.manifest
    assert manifest.verification is not None
    assert manifest.verification.passed
    assert manifest.verification.source_records_compared == 20
    assert manifest.pack_migration.tree_rewrite_cache_hits == 1900
    assert manifest.folders[0].logical_bytes_before == 20 * 401
    assert manifest.folders[0].logical_bytes_after == 20 * 397
    assert manifest.folders[0].files_removed == 20
    (removed,) = result.removed_paths
    assert (removed.path, removed.snapshots) == ("/base/dir1/file", 20)


def test_trees_only_bounds_and_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "src"
    _fixture(source, encrypted=True)
    options = RewriteOptions(read_data=False)
    events: list[Progress] = []
    full = rewrite_backup_set(source, "plan", RULES, password="test")
    pack = source / "plan/blobpacks/00/data.pack"
    pack.write_bytes(bytes(pack.stat().st_size))
    with pytest.raises(ArqCryptoError):
        rewrite_backup_set(source, "plan", RULES, password="test")
    original_read = ObjectReader.read

    def trees_only(self: ObjectReader, loc: BlobLoc) -> tuple[bytes, os.stat_result]:
        assert loc.relative_path
        assert "/treepacks/" in loc.relative_path
        return original_read(self, loc)

    monkeypatch.setattr(ObjectReader, "read", trees_only)
    fast = rewrite_backup_set(
        source, "plan", RULES, password="test", options=options, progress=events.append
    )
    assert fast.folders == full.folders
    assert fast.source_referenced_bytes == full.source_referenced_bytes
    assert fast.pack_migration.migrated_packed_bytes == full.pack_migration.migrated_packed_bytes
    assert (
        fast.pack_migration.migrated_unpacked_bytes == full.pack_migration.migrated_unpacked_bytes
    )
    assert any("not verified" in warning for warning in fast.warnings)
    assert events[-1].bytes_read > 0
    assert events[-1].records_done == 2
    pack.write_bytes(b"short")
    with pytest.raises(ArqFormatError, match="bounds"):
        rewrite_backup_set(source, "plan", RULES, password="test", options=options)
    with pytest.raises(ArqSafetyError, match="trees-only"):
        rewrite_backup_set(source, "plan", RULES, options=replace(APPLY, read_data=False))


def test_group_readable_and_progress(tmp_path: Path) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    _fixture(source)
    options = replace(APPLY, publish_mode="group-readable")
    with pytest.raises(ArqSafetyError, match="hardlink"):
        rewrite_backup_set(
            source,
            "plan",
            RULES,
            output_root=out,
            options=replace(options, pack_config=PackConfig(copy_mode="hardlink")),
        )
    events: list[Progress] = []
    report = rewrite_backup_set_detailed(
        source, "plan", RULES, output_root=out, options=options, progress=events.append
    )
    for path in (out, *out.rglob("*")):
        assert stat.S_IMODE(path.stat().st_mode) == (0o750 if path.is_dir() else 0o640)
    latest = {event.phase: event for event in events}
    assert list(latest) == ["rewrite", "verify", "compare"]
    for event in latest.values():
        assert event.records_done == event.records_total == 2
        assert event.bytes_read > 0
    stats = report.manifest.pack_migration
    assert latest["rewrite"].trees_written == stats.output_trees_written
    assert (
        latest["rewrite"].blobs_migrated
        == stats.migrated_packed_blobs + stats.migrated_unpacked_blobs
    )


def test_verification_rechecks_object_versions(tmp_path: Path) -> None:
    _fixture(tmp_path)

    def change(progress: Progress) -> None:
        if progress.records_done == progress.records_total:
            (tmp_path / STANDALONE).write_bytes(b"bad")

    report = verify_backup_set(tmp_path, "plan", progress=change)
    assert not report.passed
    assert "changed" in " ".join(report.errors)


def test_encrypted_plan_requires_authentication_without_drops(tmp_path: Path) -> None:
    _fixture(tmp_path, encrypted=True)
    plan = tmp_path / "plan/backupplan.json"
    for raw in (b"{}", encrypt_arqo(b"{}", KEYS)[:-1]):
        plan.write_bytes(raw)
        with pytest.raises(ArqCryptoError):
            read_inventory(tmp_path, "plan", "test")
        assert not verify_backup_set(tmp_path, "plan", password="test").passed


def test_record_error_types_and_counts() -> None:
    root = LogicalPath.from_local_path("/base")
    rules = RuleSet.from_patterns(["wt-*/"])
    kept: JsonObject = {"relativePath": "wt-file", "pathIsDirectory": False}
    obj: JsonObject = {
        "backupRecordErrors": [
            kept,
            {"relativePath": "wt-dir", "pathIsDirectory": True},
            {"relativePath": "wt-unknown"},
            {"relativePath": "wt-dir/file", "pathIsDirectory": False},
        ],
        "errorCount": 4,
    }
    assert filter_errors(obj, root, rules) == ([kept], 3)
    obj["errorCount"] = 5
    with pytest.raises(ArqFormatError, match="count mismatch"):
        filter_errors(obj, root, rules)
    obj["errorCount"] = 4
    for invalid in ("false", 0, None):
        kept["pathIsDirectory"] = invalid
        with pytest.raises(ArqFormatError, match="pathIsDirectory"):
            filter_errors(obj, root, rules)


@pytest.mark.parametrize(
    ("key", "bad"), [("nodeTreeVersion", 99), ("nodeTreeVersion", 4), ("errorCount", 4)]
)
def test_reject_inconsistent_record(tmp_path: Path, key: str, bad: int) -> None:
    _fixture(tmp_path)
    path = tmp_path / FOLDER / "backuprecords/00/1.backuprecord"
    obj = decode_record_object(path.read_bytes())
    obj[key] = bad
    path.write_bytes(lz4_compress_arq(json.dumps(obj).encode()))
    with pytest.raises(ArqFormatError):
        rewrite_backup_set(tmp_path, "plan", RULES)
    assert not verify_backup_set(tmp_path, "plan").passed


@pytest.mark.parametrize("mutation", ["error", "missing", "v4", "opaque", "nested"])
def test_compare_exact_record_metadata(tmp_path: Path, mutation: str) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    _fixture(source)
    rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    path = out / FOLDER / "backuprecords/00/1.backuprecord"
    obj = decode_record_object(path.read_bytes())
    root = require_object(obj["node"])
    if mutation == "error":
        obj["backupRecordErrors"] = [{"relativePath": "two/data", "message": "changed"}]
    elif mutation == "missing":
        obj["backupRecordErrors"] = []
        obj["errorCount"] = 0
    elif mutation == "v4":
        root["documentID"] = 123
    elif mutation == "opaque":
        root["future"] = {"offset": 3}
    else:
        require_object(root["treeBlobLoc"])["future"] = False
    path.write_bytes(encode_backup_record(obj, extra_namespaces=frozenset({"cold"})))
    assert verify_backup_set(out, "plan", rules=RULES).passed
    with pytest.raises(ArqVerificationError, match="metadata changed"):
        compare_with_source(source, out, "plan", RULES)


def test_removal_roots_descendants_and_dropped_folder(tmp_path: Path) -> None:
    _fixture(tmp_path)
    records = tmp_path / FOLDER / "backuprecords/00"
    (records / "same-date.backuprecord").write_bytes((records / "0.backuprecord").read_bytes())
    rules = RuleSet.from_patterns(["one/"])
    options = RewriteOptions(collect_removed_paths=True)
    roots = rewrite_backup_set_detailed(tmp_path, "plan", rules, options=options).removed_paths
    assert [(entry.path, entry.snapshots) for entry in roots] == [("/base/one", 3)]
    options = replace(options, removed_report_descendants=True)
    paths = rewrite_backup_set_detailed(tmp_path, "plan", rules, options=options).removed_paths
    assert [(entry.path, entry.snapshots) for entry in paths] == [
        ("/base/one", 3),
        ("/base/one/data", 3),
    ]
    drop = RuleSet.from_patterns([], drop_folder_uuids=["folder"])
    paths = rewrite_backup_set_detailed(tmp_path, "plan", drop, options=options).removed_paths
    kinds = {entry.path: entry.kind for entry in paths}
    assert kinds["/base"] == "dropped_folder"
    assert kinds["/base/dead"] == "deleted_dir"
    assert kinds["/base/two/data"] == "live_file"
    assert all(entry.snapshots == 3 for entry in paths)


def test_mixed_removal_kinds(tmp_path: Path) -> None:
    items: tuple[SyntheticFileSpec | SyntheticDirSpec, ...] = (
        SyntheticFileSpec(b"a"),
        SyntheticDirSpec(),
        SyntheticFileSpec(b"b", deleted=True),
        SyntheticDirSpec(deleted=True),
    )
    snapshots = tuple(
        SyntheticSnapshotSpec(1700000000 + i, SyntheticDirSpec((("name", item),)))
        for i, item in enumerate(items)
    )
    folder = SyntheticFolderSpec("folder", "/base", "base", snapshots)
    built = build_synthetic_backup(
        tmp_path / "src", SyntheticBackupSpec((folder,), is_encrypted=False)
    )
    paths = rewrite_backup_set_detailed(
        built.root,
        built.plan_uuid,
        RuleSet.from_patterns(["name"]),
        options=RewriteOptions(collect_removed_paths=True),
    ).removed_paths
    assert {entry.kind for entry in paths} == {
        "live_file",
        "live_dir",
        "deleted_file",
        "deleted_dir",
    }
    assert all(entry.snapshots == 1 for entry in paths)


@pytest.mark.parametrize(
    ("pattern", "protected"),
    [
        ("one/", "/base/one"),
        ("/base/*/", "/base/two/data"),
        ("data", "/base/one"),
        ("", "/base/dead/data"),
    ],
)
def test_protection_rechecks_source_removals(tmp_path: Path, pattern: str, protected: str) -> None:
    source, output = tmp_path / "src", tmp_path / "out"
    _fixture(source)
    patterns = [pattern] if pattern else []
    drops = [] if pattern else ["folder"]
    rules = RuleSet.from_patterns(
        patterns,
        drop_folder_uuids=drops,
        protected_patterns=[protected],
        allow_protected_removal=["/base/two/data"],
    )
    with pytest.raises(ArqSafetyError, match="protected path") as exc:
        rewrite_backup_set(source, "plan", rules, output_root=output, options=APPLY)
    assert protected in str(exc.value)
    assert not output.exists()
    unsafe = RuleSet.from_patterns(patterns, drop_folder_uuids=drops)
    rewrite_backup_set(source, "plan", unsafe, output_root=output, options=APPLY)
    with pytest.raises(ArqSafetyError, match="protected path"):
        compare_with_source(source, output, "plan", rules)
    assert not verify_backup_set(output, "plan", rules=rules, source_root=source).passed


@pytest.mark.parametrize(
    ("first", "second", "sensitive"),
    [("Café", "Cafe\u0301", True), ("ß", "ss", False), ("Cache", "cache", False)],
)
def test_colliding_excluded_siblings(
    tmp_path: Path, first: str, second: str, *, sensitive: bool
) -> None:
    root = SyntheticDirSpec(((first, SyntheticDirSpec()), (second, SyntheticFileSpec(b"keep"))))
    folder = SyntheticFolderSpec(
        "folder", "/base", "base", (SyntheticSnapshotSpec(1700000000, root),)
    )
    built = build_synthetic_backup(
        tmp_path / "source", SyntheticBackupSpec((folder,), is_encrypted=False)
    )
    rewrite_backup_set(
        built.root, built.plan_uuid, RuleSet.from_patterns(["unrelated"], case_sensitive=sensitive)
    )
    rules = RuleSet.from_patterns([first + "/"], case_sensitive=sensitive)
    with pytest.raises(ArqSafetyError, match="collision") as exc:
        rewrite_backup_set(built.root, built.plan_uuid, rules)
    assert first in str(exc.value)
    assert second in str(exc.value)


@pytest.mark.parametrize("phase", ["verify", "compare"])
def test_target_inventory_rechecked_after_last_record(tmp_path: Path, phase: str) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    _fixture(source)
    rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)

    def change(progress: Progress) -> None:
        if progress.phase == phase and progress.records_done == progress.records_total:
            if phase == "verify":
                (out / FOLDER / "backuprecords/00/1.backuprecord").unlink()
            else:
                (out / STANDALONE).write_bytes(b"bad")

    report = verify_backup_set(
        out,
        "plan",
        rules=RULES,
        source_root=source if phase == "compare" else None,
        progress=change,
    )
    assert not report.passed
    assert "Target inventory changed" in " ".join(report.errors)


def test_dropped_historical_roots_and_unknown_totals(tmp_path: Path) -> None:
    _fixture(tmp_path)
    records = tmp_path / FOLDER / "backuprecords/00"
    path = records / "1.backuprecord"
    obj = decode_record_object(path.read_bytes())
    obj["localPath"] = "/old"
    require_object(obj["node"])["itemSize"] = 42
    path.write_bytes(lz4_compress_arq(json.dumps(obj).encode()))
    rules = RuleSet.from_patterns([], drop_folder_uuids=["folder"])
    options = RewriteOptions(collect_removed_paths=True)
    for descendants in (True, False):
        result = rewrite_backup_set_detailed(
            tmp_path,
            "plan",
            rules,
            options=replace(options, removed_report_descendants=descendants),
        )
        assert [
            (e.path, e.snapshots, e.first_snapshot, e.last_snapshot, e.max_item_size)
            for e in result.removed_paths
            if e.kind == "dropped_folder"
        ] == [("/old", 1, 1, 1, 42), ("/base", 1, 0, 0, 8)]
    (records / "bad.backuprecord").write_bytes(lz4_compress_arq(b'{"version":12}'))
    result = rewrite_backup_set_detailed(tmp_path, "plan", rules, options=options)
    unknown = next(e for e in result.removed_paths if e.kind == "unsupported_dropped_records")
    assert unknown.snapshots == 1
    assert unknown.max_item_size is unknown.first_snapshot is None
    assert result.manifest.folders[0].logical_bytes_before is None
    assert dict(result.manifest.pack_migration.move_reason_counts) == {"unsupported_record": 3}
    assert any(
        "Source pack histogram incomplete (diagnostic only)" in w for w in result.manifest.warnings
    )
    assert PurgeManifest.from_json_str(result.manifest.to_json_str()) == result.manifest
    protected = RuleSet.from_patterns(
        [], drop_folder_uuids=["folder"], protected_patterns=["secret"]
    )
    with pytest.raises(ArqSafetyError, match="unsupported"):
        rewrite_backup_set(tmp_path, "plan", protected)


@pytest.mark.parametrize("raw", [b'{"truncated":', b"ARQOinvalid"])
def test_validate_folder_index_without_drops(tmp_path: Path, raw: bytes) -> None:
    _fixture(tmp_path, encrypted=True)
    (tmp_path / "plan/backupfolders.json").write_bytes(raw)
    with pytest.raises((ArqCryptoError, ArqFormatError)):
        rewrite_backup_set(tmp_path, "plan", RULES, password="test")
    assert not verify_backup_set(tmp_path, "plan", password="test").passed


def test_encrypted_migration_checks_plaintext_identifier(tmp_path: Path) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    _fixture(source, encrypted=True)
    (source / "plan/blobpacks/00/data.pack").write_bytes(b"old" + encrypt_arqo(b"evil", KEYS))
    with pytest.raises(ArqFormatError, match="identifier"):
        rewrite_backup_set(source, "plan", RULES, password="test", output_root=out, options=APPLY)
    assert not out.exists()


def test_rewrite_warns_and_preserves_conflicting_error(tmp_path: Path) -> None:
    source, out = tmp_path / "src", tmp_path / "out"
    _fixture(source)
    record = FOLDER / "backuprecords/00/0.backuprecord"
    obj = decode_record_object((source / record).read_bytes())
    conflict: JsonObject = {"localPath": "/base/two/data", "relativePath": "one/data"}
    obj["backupRecordErrors"] = [
        conflict,
        {"localPath": "/base/one/data", "relativePath": "one/data"},
    ]
    obj["errorCount"] = 2
    (source / record).write_bytes(lz4_compress_arq(json.dumps(obj).encode()))
    manifest = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert any("disagree" in warning for warning in manifest.warnings)
    after = decode_record_object((out / record).read_bytes())
    assert after["errorCount"] == 1
    assert after["backupRecordErrors"] == [conflict]


@pytest.mark.parametrize(
    ("first", "second", "sensitive"),
    [
        ("Café", "Cafe\u0301", True),
        ("Cache", "cache", False),
        ("I", "\u0131", False),
        ("s", "\u017f", False),
        ("K", "\u212a", False),
        ("ß", "ss", False),
    ],
)
def test_retained_collisions_block_descendant_removal_and_override(
    tmp_path: Path, first: str, second: str, *, sensitive: bool
) -> None:
    child = SyntheticDirSpec((("node_modules", SyntheticDirSpec()),))
    root = SyntheticDirSpec(((first, child), (second, child)))
    folder = SyntheticFolderSpec(
        "home", "/Users/mac/Documents", "home", (SyntheticSnapshotSpec(1700000000, root),)
    )
    source, output = tmp_path / "source", tmp_path / "output"
    built = build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    plan = built.plan_uuid
    reference = tmp_path / "reference"
    rewrite_backup_set(
        source,
        plan,
        RuleSet.from_patterns([], case_sensitive=sensitive),
        output_root=reference,
        options=APPLY,
    )
    direct = RuleSet.from_patterns([first], case_sensitive=sensitive)
    assert direct.match((second,), ()) is not None
    for exclusion, suffix in (
        (first, ""),
        ("node_modules/", "/node_modules"),
        ("unrelated", "/node_modules"),
    ):
        rules = RuleSet.from_patterns(
            [exclusion],
            protected_patterns=["/Users/*/Documents"],
            allow_protected_removal=[f"/Users/mac/Documents/{first}{suffix}"],
            case_sensitive=sensitive,
        )
        with pytest.raises(ArqSafetyError, match="collision"):
            rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
        assert not output.exists()
        with pytest.raises(ArqSafetyError, match="collision"):
            compare_with_source(source, reference, plan, rules)
        assert not verify_backup_set(reference, plan, rules=rules, source_root=source).passed


@pytest.mark.parametrize("alias", ["Cafe\u0301", "CAFÉ"])
def test_literal_overrides_use_raw_components(tmp_path: Path, alias: str) -> None:
    root = SyntheticDirSpec(((alias, SyntheticDirSpec()),))
    folder = SyntheticFolderSpec(
        "home", "/base", "base", (SyntheticSnapshotSpec(1700000000, root),)
    )
    built = build_synthetic_backup(
        tmp_path / "source", SyntheticBackupSpec((folder,), is_encrypted=False)
    )

    def rules(name: str) -> RuleSet:
        return RuleSet.from_patterns(
            ["Café/"],
            case_sensitive=False,
            protected_patterns=["/base"],
            allow_protected_removal=["/base/" + name],
        )

    with pytest.raises(ArqSafetyError, match="protected path"):
        rewrite_backup_set(built.root, built.plan_uuid, rules("Café"))
    assert rewrite_backup_set(built.root, built.plan_uuid, rules(alias)).allowed_removal_roots == (
        "/base/" + alias,
    )


@pytest.mark.parametrize("dropped", [True, False])
def test_protected_error_only_history(tmp_path: Path, *, dropped: bool) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    relative = "Documents/project/node_modules/private.js"
    error: JsonObject = {
        "localPath": "/Users/mac/" + relative,
        "relativePath": relative,
        "pathIsDirectory": False,
    }
    snap = SyntheticSnapshotSpec(1700000000, SyntheticDirSpec(), errors=(error,))
    folder = SyntheticFolderSpec("home", "/Users/mac", "home", (snap,))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    drops = ["home"] if dropped else []

    def policy(*allow: str) -> RuleSet:
        return RuleSet.from_patterns(
            ["node_modules/"],
            drop_folder_uuids=drops,
            protected_patterns=["/Users/*/Documents"],
            allow_protected_removal=allow,
        )

    if dropped:
        for rules in (policy(), policy("/Users/mac")):
            with pytest.raises(ArqSafetyError, match="protected path"):
                rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
            assert not output.exists()
        authorized = policy("/Users/mac", "/Users/mac/Documents")
    else:
        rules = policy("/Users/mac/" + relative)
        report = rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
        assert any("retaining record error" in message for message in report.warnings)
        assert not report.allowed_removal_roots
        doc = next(iter(read_inventory(output, plan, None).folders[0].records.values()))
        assert doc.original["backupRecordErrors"] == [error]
        assert verify_backup_set(output, plan, rules=rules, source_root=source).passed
        authorized = policy("/Users/mac/Documents/project/node_modules")
    unsafe = tmp_path / "unsafe"
    result = rewrite_backup_set_detailed(
        source,
        plan,
        authorized,
        output_root=unsafe,
        options=replace(APPLY, collect_removed_paths=True),
    )
    assert result.manifest.bypassed_protected_paths == ("/Users/mac/Documents",)
    assert any(
        e.bypassed_protected_paths == ("/Users/mac/Documents",) for e in result.removed_paths
    )
    with pytest.raises((ArqSafetyError, ArqVerificationError)):
        compare_with_source(source, unsafe, plan, policy())
    assert not verify_backup_set(unsafe, plan, rules=policy(), source_root=source).passed


def test_protected_errors_containing_anchored_or_observed_descendants() -> None:
    root = LogicalPath.from_local_path("/Users/mac")
    rules = RuleSet.from_patterns(
        ["cache/", "other/", "unrelated/"],
        protected_patterns=["/Users/*/cache/**/history", "Target.sparsebundle"],
    )
    errors: JsonObject = {
        "backupRecordErrors": [
            {"relativePath": "cache"},
            {"relativePath": "other"},
            {"relativePath": "other/Target.sparsebundle/file"},
            {"relativePath": "unrelated"},
        ]
    }
    warnings: set[str] = set()
    retained, removed = filter_errors(errors, root, rules, warnings=warnings)
    assert removed == 1
    assert len(retained) == 3
    assert all("unrelated" not in str(entry) for entry in retained)
    assert warnings


@pytest.mark.parametrize(
    ("first", "second", "allow"),
    [
        ("/ordinary", "/protected", False),
        ("/protected", "/ordinary", False),
        ("/protected/first", "/protected/second", True),
    ],
)
def test_shared_physical_tree_across_folders(
    tmp_path: Path, first: str, second: str, *, allow: bool
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    _fixture(source)
    for uuid, base in (("a", first), ("b", second)):
        directory = source / "plan/backupfolders" / uuid
        directory.mkdir()
        (directory / "backupfolder.json").write_bytes(
            encode_backup_folder({"localPath": base, "name": uuid}, None)
        )
        records = directory / "backuprecords/00"
        records.mkdir(parents=True)
        record = decode_record_object(
            (source / FOLDER / "backuprecords/00/0.backuprecord").read_bytes()
        )
        record.update(
            {"localPath": base, "backupFolderUUID": uuid, "backupRecordErrors": [], "errorCount": 0}
        )
        (records / "0.backuprecord").write_bytes(
            encode_backup_record(record, None, extra_namespaces=frozenset({"cold"}))
        )
    overrides = [first + "/one"] if allow else []
    rules = RuleSet.from_patterns(
        ["one/"], protected_patterns=["/protected"], allow_protected_removal=overrides
    )
    with pytest.raises(ArqSafetyError, match="protected path"):
        rewrite_backup_set(source, "plan", rules, output_root=output, options=APPLY)
    assert not output.exists()
    rewrite_backup_set(
        source, "plan", RuleSet.from_patterns(["one/"]), output_root=output, options=APPLY
    )
    with pytest.raises(ArqSafetyError, match="protected path"):
        compare_with_source(source, output, "plan", rules)


def test_collision_on_missing_error_descendant(tmp_path: Path) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    root = SyntheticDirSpec((("I", SyntheticDirSpec()), ("\u0131", SyntheticDirSpec())))
    error: JsonObject = {"relativePath": "I/missing/file"}
    snapshot = SyntheticSnapshotSpec(1700000000, root, errors=(error,))
    folder = SyntheticFolderSpec("home", "/base", "home", (snapshot,))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    rules = RuleSet.from_patterns(
        ["missing/"],
        case_sensitive=False,
        protected_patterns=["/base"],
        allow_protected_removal=["/base/I/missing"],
    )
    with pytest.raises(ArqSafetyError, match="collision"):
        rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
    assert not output.exists()
    rewrite_backup_set(
        source, plan, RuleSet.from_patterns(["missing/"]), output_root=output, options=APPLY
    )
    with pytest.raises(ArqSafetyError, match="collision"):
        compare_with_source(source, output, plan, rules)


def test_new_nested_error_protection_requires_additional_override() -> None:
    root = LogicalPath.from_local_path("/base")
    error: JsonObject = {"relativePath": "cache/secret/lost"}
    obj: JsonObject = {"backupRecordErrors": [error]}
    for literals, expected in ((["/base/cache"], 0), (["/base/cache", "/base/cache/secret"], 1)):
        rules = RuleSet.from_patterns(
            ["cache/"], protected_patterns=["/base/**", "secret"], allow_protected_removal=literals
        )
        warnings: set[str] = set()
        assert filter_errors(obj, root, rules, warnings=warnings)[1] == expected
        assert bool(warnings) == (expected == 0)


def _shipped_protections() -> list[str]:
    policy = RuleSet.from_file(Path(rewriter.__file__).with_name("protected-paths.txt"))
    return [rule.raw_pattern for rule in policy.rules]


def _bundle() -> SyntheticDirSpec:
    bands = SyntheticDirSpec((("0", SyntheticFileSpec(b"history")),))
    return SyntheticDirSpec((("bands", bands),))


@pytest.mark.parametrize("inner_name", ["Target.sparsebundle", "Other.sparsebundle"])
def test_nested_bundle_requires_its_own_override(tmp_path: Path, inner_name: str) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    base = "/Users/mac/Documents/project"
    removal = base + "/node_modules"
    outer = removal + "/Target.sparsebundle"
    inner = outer + "/recovered/" + inner_name
    recovered = SyntheticDirSpec(((inner_name, _bundle()),))
    bundle = SyntheticDirSpec((("recovered", recovered),))
    modules = SyntheticDirSpec((("Target.sparsebundle", bundle),))
    root = SyntheticDirSpec((("node_modules", modules),))
    folder = SyntheticFolderSpec("home", base, "home", (SyntheticSnapshotSpec(1700000000, root),))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    protected = _shipped_protections()
    if inner_name == "Other.sparsebundle":
        protected = ["/Users/*/Documents/**", "*.sparsebundle"]

    def policy(*allowed: str) -> RuleSet:
        return RuleSet.from_patterns(
            ["node_modules/"], protected_patterns=protected, allow_protected_removal=allowed
        )

    incomplete = policy(removal, outer)
    with pytest.raises(ArqSafetyError, match="protected path") as exc:
        rewrite_backup_set(source, plan, incomplete, output_root=output, options=APPLY)
    assert inner in str(exc.value)
    assert not output.exists()
    result = rewrite_backup_set_detailed(
        source,
        plan,
        policy(removal, outer, inner),
        output_root=output,
        options=replace(APPLY, collect_removed_paths=True),
    )
    assert result.manifest.allowed_removal_roots == (removal, outer, inner)
    bypassed = ("/Users/mac/Documents", outer, inner)
    assert result.manifest.bypassed_protected_paths == bypassed
    assert (
        next(e for e in result.removed_paths if e.path == removal).bypassed_protected_paths
        == bypassed
    )
    with pytest.raises(ArqSafetyError, match="protected path") as exc:
        compare_with_source(source, output, plan, incomplete)
    assert inner in str(exc.value)


@pytest.mark.parametrize("evidence", ["stored", "error"])
@pytest.mark.parametrize("authorize_lower_root", [False, True])
def test_error_retained_after_protected_evidence_removed(
    tmp_path: Path, evidence: str, *, authorize_lower_root: bool
) -> None:
    source, output, live = tmp_path / "source", tmp_path / "output", tmp_path / "live"
    directory: JsonObject = {"relativePath": "cache", "pathIsDirectory": True}
    errors = [directory]
    root = SyntheticDirSpec()
    if evidence == "stored":
        cache = SyntheticDirSpec((("Target.sparsebundle", _bundle()),))
        root = SyntheticDirSpec((("Cache", cache),))
    else:
        errors.append(
            {"relativePath": "Cache/Target.sparsebundle/bands/0", "pathIsDirectory": False}
        )
    snapshot = SyntheticSnapshotSpec(1700000000, root, errors=tuple(errors))
    folder = SyntheticFolderSpec("home", "/base", "home", (snapshot,))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    shutil.copytree(source, live)
    allowed = ["/base/Cache", "/base/Cache/Target.sparsebundle"]
    if authorize_lower_root:
        allowed.append("/base/cache")
    rules = RuleSet.from_patterns(
        ["cache/"],
        case_sensitive=False,
        protected_patterns=_shipped_protections(),
        allow_protected_removal=allowed,
    )
    dry = rewrite_backup_set(source, plan, rules)
    manifest = rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
    assert dry.warnings == manifest.warnings
    missing = "/base/cache/Target.sparsebundle" if authorize_lower_root else "/base/cache"
    assert any(f"authorize {missing!r}; retaining record error" in w for w in manifest.warnings)
    assert manifest.allowed_removal_roots == ("/base/Cache", "/base/Cache/Target.sparsebundle")
    assert manifest.folders[0].errors_removed == len(errors) - 1
    doc = next(iter(read_inventory(output, plan, None).folders[0].records.values()))
    assert doc.original["backupRecordErrors"] == [directory]
    assert doc.original["errorCount"] == 1
    assert verify_backup_set(output, plan, rules=rules).passed
    assert check_fresh(source, live, output, plan, rules).source_records_compared == 1
    # A replacement that lost the retained error must fail source equivalence.
    unsafe = tmp_path / "unsafe"
    unprotected = RuleSet.from_patterns(["cache/"], case_sensitive=False)
    rewrite_backup_set(source, plan, unprotected, output_root=unsafe, options=APPLY)
    with pytest.raises(ArqVerificationError, match="Snapshot record metadata changed"):
        check_fresh(source, live, unsafe, plan, rules)


def test_directory_only_error_uses_unique_stored_kind(tmp_path: Path) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    project = SyntheticDirSpec((("node_modules", SyntheticFileSpec(b"keep")),))
    root = SyntheticDirSpec((("project", project),))
    known: JsonObject = {"relativePath": "project/node_modules"}
    missing: JsonObject = {"relativePath": "other/node_modules"}
    snapshot = SyntheticSnapshotSpec(1700000000, root, errors=(known, missing))
    folder = SyntheticFolderSpec("home", "/Users/mac", "home", (snapshot,))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    rules = RuleSet.from_patterns(["node_modules/"], protected_patterns=_shipped_protections())
    manifest = rewrite_backup_set(source, plan, rules, output_root=output, options=APPLY)
    assert manifest.folders[0].errors_removed == 1
    doc = next(iter(read_inventory(output, plan, None).folders[0].records.values()))
    assert doc.original["backupRecordErrors"] == [known]
    assert doc.original["errorCount"] == 1
    assert verify_backup_set(output, plan, rules=rules, source_root=source).passed


def test_destination_error_tolerance_requires_possible_lost_evidence(tmp_path: Path) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    directory: JsonObject = {"relativePath": "cache", "pathIsDirectory": True}
    regular: JsonObject = {"relativePath": "cache/data", "pathIsDirectory": False}
    snapshot = SyntheticSnapshotSpec(1700000000, SyntheticDirSpec(), errors=(directory, regular))
    folder = SyntheticFolderSpec("home", "/base", "home", (snapshot,))
    plan = build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), is_encrypted=False)
    ).plan_uuid
    # Keep both errors to exercise verification independently of the source filter.
    rewrite_backup_set(source, plan, RuleSet(()), output_root=output, options=APPLY)
    for protected, count in (("Target.sparsebundle", 1), ("/base/other", 2), ("/base/**", 2)):
        rules = RuleSet.from_patterns(
            ["cache/"], protected_patterns=[protected], allow_protected_removal=["/base/cache"]
        )
        report = verify_backup_set(output, plan, rules=rules)
        assert not report.passed
        assert report.excluded_paths_found == count
