"""Synthetic partial repacking and independent storage verification."""

import os
import shutil
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from time import perf_counter
from typing import BinaryIO

import pytest

from arq_purge import blobs, rewriter, verify
from arq_purge.blobs import KeptPack, ObjectReader, PackConfig
from arq_purge.cli import main
from arq_purge.errors import ArqSafetyError
from arq_purge.format import decode_tree, encode_backup_record, encode_tree
from arq_purge.report import PurgeManifest
from arq_purge.rewriter import RewriteOptions, rewrite_backup_set
from arq_purge.rules import RuleSet
from arq_purge.synthetic import (
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
)
from arq_purge.verify import read_inventory, verify_backup_set

APPLY = RewriteOptions(dry_run=False)
RULES = RuleSet.from_patterns(["remove"])


def _folder(root: SyntheticDirSpec, name: str = "base") -> SyntheticFolderSpec:
    return SyntheticFolderSpec(name, "/" + name, name, (SyntheticSnapshotSpec(1700000000, root),))


def _with_gap(source: Path, gap: int = 10) -> Path:
    file = SyntheticFileSpec(b"a" * 90, compression=0)
    folder = _folder(SyntheticDirSpec((("keep", file), ("duplicate", file))))
    build_synthetic_backup(
        source, SyntheticBackupSpec((folder,), plan_uuid="plan", is_encrypted=False)
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    with pack.open("ab") as stream:
        stream.write(b"x" * gap)
    return pack.relative_to(source)


@pytest.mark.parametrize(
    ("gap", "threshold", "keep"),
    [
        (0, 0, True),
        (1, 0, False),
        (9, 10, True),
        (10, 10, True),
        (11, 10, False),
        (91, 100, True),
    ],
)
def test_max_unused_percent(tmp_path: Path, gap: int, threshold: int, *, keep: bool) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source, gap)
    original = (source / pack).read_bytes()
    config = PackConfig(max_unused_percent=threshold)
    dry = rewrite_backup_set(source, "plan", RULES, options=RewriteOptions(pack_config=config))
    applied = rewrite_backup_set(
        source,
        "plan",
        RULES,
        output_root=out,
        options=RewriteOptions(dry_run=False, pack_config=config),
    )
    stats = applied.pack_migration
    assert applied.verification is not None
    assert applied.verification.passed
    assert stats.kept_packs == (2 if keep else 0)
    assert stats.reused_trees == int(keep)
    assert stats.migrated_packed_bytes == (0 if keep else 90)
    assert (
        stats.kept_dead_bytes
        == applied.verification.unreferenced_pack_bytes
        == (gap if keep else 0)
    )
    assert dry.pack_migration.kept_pack_bytes == stats.kept_pack_bytes
    for manifest in (dry, applied):
        assert any("Unreferenced old data stays" in w for w in manifest.warnings) == bool(
            stats.kept_dead_bytes
        )
    assert stats.kept_pack_bytes == stats.copy_file_range_bytes + stats.buffered_copy_bytes
    assert applied.output_stored_bytes == sum(p.stat().st_size for p in out.rglob("*.pack"))
    assert PurgeManifest.from_json_str(applied.to_json_str()) == applied
    assert (source / pack).read_bytes() == original
    assert (out / pack).exists() == keep
    if keep:
        assert (out / pack).read_bytes() == original
        assert not (source / pack).samefile(out / pack)
    else:
        (new,) = (out / "plan/blobpacks").rglob("*.pack")
        assert new.read_bytes() == b"a" * 90
        with new.open("ab") as stream:
            stream.write(b"!")
        assert not verify_backup_set(
            out,
            "plan",
            strict_storage=True,
            source_root=source,
            rules=RULES,
            max_unused_percent=100,
        ).passed


def test_strict_storage_requires_original_gaps_and_bytes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, live, out = tmp_path / "source", tmp_path / "live", tmp_path / "out"
    pack = _with_gap(source, 11)
    shutil.copytree(source, live)
    args = ["--plan-uuid", "plan", "--exclude", "remove", "--source-root", str(source)]
    rewrite = ["rewrite", *args, "--apply", "--output-root", str(out)]
    for invalid in ("-1", "101", "0.5"):
        assert main([*rewrite, "--max-unused-percent", invalid]) == 2
    threshold = ["--max-unused-percent", "11"]
    assert main([*rewrite, *threshold]) == 0
    assert "Warning: Unreferenced old data stays in reused packs" in capsys.readouterr().err
    assert not verify_backup_set(out, "plan", strict_storage=True).passed
    verify = ["verify", *args, "--target-root", str(out), "--strict-storage"]
    fresh = ["check-fresh", *args, "--live-root", str(live), "--new-root", str(out)]
    for command in (verify, fresh):
        assert main(command) != 0
        assert main([*command, *threshold]) == 0
    target = out / pack
    target.write_bytes(target.read_bytes()[:-1] + b"!")
    assert verify_backup_set(out, "plan", source_root=source, rules=RULES).passed
    assert main([*verify, *threshold]) != 0


def test_later_dropped_folder_forces_repack_even_for_shared_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    shared = SyntheticFileSpec(b"a" * 90, compression=0)
    keep = _folder(SyntheticDirSpec((("sub", SyntheticDirSpec((("keep", shared),))),)))
    dropped = _folder(SyntheticDirSpec((("remove", shared),)), "later")
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (keep, dropped),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(tree_pack_target_bytes=1),
        ),
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    with pack.open("ab") as stream:
        stream.write(b"x")
    rules = RuleSet.from_patterns([], drop_folder_uuids=["later"])
    result = rewrite_backup_set(source, "plan", rules, output_root=out, options=APPLY)
    assert result.pack_migration.kept_packs == 0
    assert result.pack_migration.output_trees_written == 2
    assert result.pack_migration.migrated_packed_bytes == 90
    # The original pack and live ranges alone aren't sufficient: this otherwise
    # equivalent output was built without knowing about the dropped references.
    other = tmp_path / "other"
    shutil.copytree(source, other)
    shutil.rmtree(other / "plan/backupfolders/later")
    unsafe = tmp_path / "unsafe"
    rewrite_backup_set(other, "plan", RuleSet(()), output_root=unsafe, options=APPLY)
    assert verify_backup_set(unsafe, "plan", rules=rules, source_root=source).passed
    assert not verify_backup_set(
        unsafe, "plan", rules=rules, source_root=source, strict_storage=True, max_unused_percent=100
    ).passed
    # Even a bogus plan that exactly matches the target cannot authorize this gap.
    bad_plan = {"/" + pack.relative_to(source).as_posix(): KeptPack(91, 1, [(0, 90)])}
    monkeypatch.setattr(verify, "plan_packs", lambda *args: bad_plan)
    report = verify_backup_set(unsafe, "plan", rules=rules, source_root=source, strict_storage=True)
    assert not report.passed
    assert any("Removed object may reference a kept pack" in e for e in report.errors)


@pytest.mark.parametrize("descriptor", ["shared", "double-slash", "dot", "unpacked", "missing"])
def test_rule_removed_reference_forces_repack(tmp_path: Path, descriptor: str) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source)
    if descriptor != "shared":
        # Change only the removed reference to the shared blob. Binary tree locations
        # can carry malformed paths even though record JSON paths are validated.
        inventory = read_inventory(source, "plan", None)
        (doc,) = inventory.folders[0].records.values()
        root = doc.node.tree_blob_loc
        assert root is not None
        with closing(ObjectReader(source, "plan", inventory.config, None)) as reader:
            tree = decode_tree(reader.plaintext(root))
            kept, (name, removed) = tree.children
            (blob,) = removed.data_blob_locs
            path = "/" + pack.as_posix()
            if descriptor == "double-slash":
                path = path.replace("/blobpacks/", "//blobpacks/")
            elif descriptor == "dot":
                path = path.replace("/blobpacks/", "/blobpacks/./")
            bad = replace(
                blob,
                relative_path=None if descriptor == "missing" else path,
                is_packed=descriptor != "unpacked",
            )
            child = replace(removed, data_blob_locs=(bad,))
            raw = encode_tree(replace(tree, children=(kept, (name, child))))
            updated = replace(
                root, blob_identifier=reader.identifier(raw), length=len(raw), compression_type=0
            )
        (tree_pack,) = (source / "plan/treepacks").rglob("*.pack")
        tree_pack.write_bytes(raw)
        (record,) = source.rglob("*.backuprecord")
        record.write_bytes(
            encode_backup_record(replace(doc, node=replace(doc.node, tree_blob_loc=updated)))
        )
    result = rewrite_backup_set(
        source, "plan", RuleSet.from_patterns(["duplicate"]), output_root=out, options=APPLY
    )
    assert result.pack_migration.kept_packs == 0
    assert result.pack_migration.migrated_packed_bytes == 90
    assert not (out / pack).exists()
    assert result.folders[0].files_removed == 1


@pytest.mark.parametrize("kind", ["data", "acl", "xattr"])
def test_removal_audit_rejects_unsafe_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    keep = SyntheticFileSpec(b"keep")
    removed = SyntheticFileSpec(b"other", storage="standardobjects")
    if kind == "data":
        removed = keep
    elif kind == "acl":
        removed = replace(removed, acl=b"keep")
    else:
        removed = replace(removed, xattrs=(b"keep",))
    root = SyntheticDirSpec((("keep", keep), ("remove", SyntheticDirSpec((("child", removed),)))))
    build_synthetic_backup(
        source, SyntheticBackupSpec((_folder(root),), plan_uuid="plan", is_encrypted=False)
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    size = pack.stat().st_size
    bad_plan = {"/" + pack.relative_to(source).as_posix().lower(): KeptPack(size, 0, [(0, size)])}
    monkeypatch.setattr(rewriter, "plan_packs", lambda *args: bad_plan)
    with pytest.raises(ArqSafetyError, match="Removed object may reference a kept pack"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


def test_threshold_move_invalidates_both_ancestor_tree_packs(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    child = SyntheticDirSpec((("file", SyntheticFileSpec(b"a" * 90, compression=0)),))
    root = SyntheticDirSpec((("sub", child),))
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(tree_pack_target_bytes=1),
        ),
    )
    assert rewrite_backup_set(source, "plan", RULES).pack_migration.kept_packs == 3
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    with pack.open("ab") as stream:
        stream.write(b"x" * 11)
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert result.pack_migration.kept_packs == 0
    assert result.pack_migration.output_trees_written == 2
    assert result.pack_migration.migrated_packed_bytes == 90


def test_unchanged_standalone_tree(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source, gap=0)
    (doc,) = read_inventory(source, "plan", None).folders[0].records.values()
    root = doc.node.tree_blob_loc
    assert root is not None
    standalone = Path("plan/standardobjects/00/tree")
    (source / standalone).parent.mkdir(parents=True)
    (tree_pack,) = (source / "plan/treepacks").rglob("*.pack")
    tree_pack.rename(source / standalone)
    loc = replace(
        root, is_packed=False, relative_path="/" + standalone.as_posix(), offset=17, length=0
    )
    (record,) = source.rglob("*.backuprecord")
    record.write_bytes(
        encode_backup_record(replace(doc, node=replace(doc.node, tree_blob_loc=loc)))
    )
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert result.pack_migration.reused_trees == 1
    assert result.pack_migration.output_tree_packs == 0
    assert (source / standalone).read_bytes() == (out / standalone).read_bytes()
    assert not (source / standalone).samefile(out / standalone)
    (rewritten,) = read_inventory(out, "plan", None).folders[0].records.values()
    assert rewritten.node.tree_blob_loc == loc


@pytest.mark.parametrize("separate", [True, False])
def test_unchanged_encrypted_tree_blob(tmp_path: Path, *, separate: bool) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    subtree = SyntheticDirSpec(
        (
            ("one", SyntheticFileSpec(b"one", storage="largeblobpack")),
            ("two", SyntheticFileSpec(b"two", storage="standardobjects")),
        )
    )
    root = SyntheticDirSpec(
        (
            ("sub", subtree),
            ("keep", SyntheticFileSpec(b"keep" * 1000)),
            ("remove", SyntheticFileSpec(b"x")),
        )
    )
    config = PackConfig(tree_pack_target_bytes=1) if separate else PackConfig()
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),), plan_uuid="plan", password="test", pack_config=config
        ),
    )
    result = rewrite_backup_set(
        source,
        "plan",
        RULES,
        output_root=out,
        password="test",
        options=RewriteOptions(dry_run=False, pack_config=PackConfig(max_unused_percent=100)),
    )
    stats = result.pack_migration
    assert stats.reused_trees == 1
    assert stats.migrated_packed_blobs == stats.migrated_unpacked_blobs == 1
    assert stats.kept_packs == (2 if separate else 1)

    def subtree_blob(path: Path) -> tuple[str | None, bytes]:
        inventory = read_inventory(path, "plan", "test")
        with closing(ObjectReader(path, "plan", inventory.config, inventory.keyset)) as reader:
            (doc,) = inventory.folders[0].records.values()
            loc = doc.node.tree_blob_loc
            assert loc is not None
            tree = decode_tree(reader.plaintext(loc))
            child = dict(tree.children)["sub"].tree_blob_loc
            assert child is not None
            return child.relative_path, reader.read(child)[0]

    old_name, original = subtree_blob(source)
    new_name, copied = subtree_blob(out)
    assert (old_name == new_name) == separate
    assert original == copied


def test_copy_file_range_partial_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source)

    def partial(src: int, dst: int, count: int) -> int:
        if os.lseek(src, 0, os.SEEK_CUR):
            raise OSError("unsupported")
        return os.write(dst, os.read(src, min(count, 5)))

    monkeypatch.setattr(os, "copy_file_range", partial, raising=False)
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    stats = result.pack_migration
    assert stats.copy_file_range_bytes == 10
    assert stats.buffered_copy_bytes == stats.kept_pack_bytes - 10


def test_kept_pack_mutation_blocks_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source)
    copy = blobs._copy_pack

    def mutate(src: BinaryIO, dest: BinaryIO, size: int) -> int:
        count = copy(src, dest, size)
        (source / pack).write_bytes(b"changed")
        return count

    monkeypatch.setattr(blobs, "_copy_pack", mutate)
    with pytest.raises(ArqSafetyError, match="changed"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


def test_partial_repack_benchmark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Compare forced full migration with planning on the same synthetic set."""
    source = tmp_path / "source"
    children = tuple(
        (
            f"dir{i}",
            SyntheticDirSpec(
                (("data", SyntheticFileSpec(bytes([i]) * 1024 * 1024, compression=0)),)
            ),
        )
        for i in range(16)
    )
    root = SyntheticDirSpec((*children, ("remove", SyntheticFileSpec(b"delete"))))
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=1024 * 1024, tree_pack_target_bytes=1),
        ),
    )

    def run(mode: str) -> int:
        start = perf_counter()
        manifest = rewrite_backup_set(
            source, "plan", RULES, output_root=tmp_path / mode, options=APPLY
        )
        elapsed = perf_counter() - start
        stats = manifest.pack_migration
        written = stats.migrated_packed_bytes + stats.output_tree_bytes
        assert manifest.output_stored_bytes == written + stats.kept_pack_bytes
        print(
            f"{mode}: new={written} buffered={stats.buffered_copy_bytes} "
            f"copy_file_range={stats.copy_file_range_bytes} total={manifest.output_stored_bytes} "
            f"time={elapsed:.4f}s"
        )
        return written

    with monkeypatch.context() as patch:
        patch.setattr(rewriter, "plan_packs", lambda *args: {})
        full = run("full")
    partial = run("partial")
    assert partial < full // 100
