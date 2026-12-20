"""Synthetic partial repacking and independent storage verification."""

import os
import shutil
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from itertools import count
from pathlib import Path
from time import perf_counter
from typing import BinaryIO
from uuid import UUID

import pytest

from arq_purge import blobs, rewriter, verify
from arq_purge.blobs import KeptPack, ObjectReader, PackConfig
from arq_purge.cli import main
from arq_purge.errors import ArqSafetyError, ArqVerificationError
from arq_purge.format import decode_tree, encode_backup_record, encode_tree
from arq_purge.model import BlobLoc
from arq_purge.packing import PackDiagnostics, plan_packs
from arq_purge.report import PhaseIO, Progress, PurgeManifest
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
    assert dry.phase_io["rewrite"].bytes_read > 0
    assert not any(io.bytes_written for io in dry.phase_io.values())
    assert all(io == PhaseIO() for k, io in dry.phase_io.items() if k != "rewrite")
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


@pytest.mark.parametrize("gap", [0, 10])
def test_snapshot_hardlinks_outside_plan_keep_independent_copies(tmp_path: Path, gap: int) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source, gap)
    packs = list(source.rglob("*.pack"))
    for sibling in ("first", "second"):
        shutil.copytree(source, tmp_path / sibling, copy_function=os.link)
    assert all(pack.stat().st_nlink == 3 for pack in packs)
    dry = rewrite_backup_set(source, "plan", RULES, options=RewriteOptions(read_data=False))
    applied = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    for result in (dry, applied):
        stats = result.pack_migration
        assert stats.kept_packs == len(packs) == 2
        assert stats.kept_pack_bytes == sum(pack.stat().st_size for pack in packs)
        assert stats.kept_dead_bytes == gap
        assert not stats.move_reason_counts
    for pack in packs:
        copy = out / pack.relative_to(source)
        assert copy.read_bytes() == pack.read_bytes()
        assert not copy.samefile(pack)
        assert pack.stat().st_nlink == 3
    assert verify_backup_set(
        out, "plan", source_root=source, rules=RULES, strict_storage=True
    ).passed


@pytest.mark.parametrize("packed", [True, False])
@pytest.mark.parametrize("budget", [None, 5])
def test_in_plan_hardlink_to_removed_only_object_repacked(
    tmp_path: Path, budget: int | None, *, packed: bool
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    keep = SyntheticFileSpec(b"shared", compression=0)
    removed = replace(keep, storage="largeblobpack" if packed else "standardobjects")
    root = SyntheticDirSpec((("keep", keep), ("remove", removed)))
    build_synthetic_backup(
        source, SyntheticBackupSpec((_folder(root),), plan_uuid="plan", is_encrypted=False)
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    namespace = "largeblobpacks" if packed else "standardobjects"
    (alias,) = (source / "plan" / namespace).glob("*/*")
    alias.unlink()
    alias.hardlink_to(pack)
    options = replace(APPLY, pack_config=PackConfig(max_unused_total=budget))
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=options)
    stats = result.pack_migration
    assert not stats.kept_packs
    assert not (out / pack.relative_to(source)).exists()
    reasons = {"inode_alias": 1, "tree_changed": 1}
    if packed:
        reasons["removed_only"] = 1
    assert dict(stats.move_reason_counts) == reasons
    assert PurgeManifest.from_json_str(result.to_json_str()) == result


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


@pytest.mark.parametrize(
    "descriptor",
    ["shared", "double-slash", "dot", "unpacked", "missing", "alias", "overlap", "conflict"],
)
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
            elif descriptor == "alias":
                path = path.removesuffix(".pack") + ".PACK"
            bad = replace(
                blob,
                offset=1 if descriptor == "overlap" else blob.offset,
                blob_identifier="a" * 64 if descriptor == "conflict" else blob.blob_identifier,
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
    rules = RuleSet.from_patterns(["duplicate"])
    result = rewrite_backup_set(source, "plan", rules, output_root=out, options=APPLY)
    assert result.pack_migration.kept_packs == 0
    assert result.pack_migration.migrated_packed_bytes == 90
    assert not (out / pack).exists()
    assert result.folders[0].files_removed == 1
    if descriptor == "alias":
        assert dict(result.pack_migration.move_reason_counts) == {"alias": 1, "tree_changed": 1}
    if descriptor == "double-slash":
        assert dict(result.pack_migration.move_reason_counts) == {"invalid_removed_path": 2}
        assert any(
            "Source pack histogram incomplete (diagnostic only)" in w for w in result.warnings
        )

    config = PackConfig(max_unused_total=100)
    if descriptor == "shared":
        kept_out = tmp_path / "kept"
        kept_result = rewrite_backup_set(
            source, "plan", rules, output_root=kept_out, options=replace(APPLY, pack_config=config)
        )
        assert kept_result.verification is not None
        assert kept_result.verification.passed
        assert kept_result.folders[0].files_removed == 1
        assert kept_result.pack_migration.kept_packs == 1
        assert kept_result.pack_migration.kept_dead_bytes == 10
        assert kept_result.pack_migration.kept_removed_bytes == 0
        assert (kept_out / pack).read_bytes() == (source / pack).read_bytes()
    else:
        dry = rewrite_backup_set(source, "plan", rules, options=RewriteOptions(pack_config=config))
        assert dry.pack_migration.kept_packs == 0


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


@pytest.mark.parametrize(
    "config", [PackConfig(), PackConfig(max_unused_percent=100, max_unused_total=0)]
)
def test_threshold_move_invalidates_both_ancestor_tree_packs(
    tmp_path: Path, config: PackConfig
) -> None:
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
    result = rewrite_backup_set(
        source, "plan", RULES, output_root=out, options=replace(APPLY, pack_config=config)
    )
    assert result.pack_migration.kept_packs == 0
    reason = "budget" if config.max_unused_total is not None else "over_threshold"
    assert dict(result.pack_migration.move_reason_counts) == {reason: 1, "dependency": 2}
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


@pytest.mark.parametrize(("writers", "kernel_bytes"), [(0, 10), (1, 5)])
def test_copy_file_range_partial_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writers: int, kernel_bytes: int
) -> None:
    monkeypatch.setattr(blobs, "_MAX_KEPT_WRITERS", writers)
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source)

    def partial(src: int, dst: int, count: int) -> int:
        if os.lseek(src, 0, os.SEEK_CUR):
            raise OSError("unsupported")
        return os.write(dst, os.read(src, min(count, 5)))

    monkeypatch.setattr(os, "copy_file_range", partial, raising=False)
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    stats = result.pack_migration
    # With a free writer the data copy starts at the gap. Without one,
    # both ordinary whole-file copies start at offset zero.
    assert stats.copy_file_range_bytes == kernel_bytes
    assert stats.buffered_copy_bytes == stats.kept_pack_bytes - kernel_bytes


@pytest.mark.parametrize("outside_link", [True, False])
def test_kept_pack_mutation_blocks_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, outside_link: bool
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = source / _with_gap(source)
    if outside_link:
        link = tmp_path / "snapshot"
        link.hardlink_to(pack)
        pack = link
    copy = blobs._copy_pack

    def mutate(src: BinaryIO, dest: BinaryIO, size: int) -> int:
        count = copy(src, dest, size)
        pack.write_bytes(b"changed")
        return count

    monkeypatch.setattr(blobs, "_copy_pack", mutate)
    with pytest.raises(ArqSafetyError, match="changed"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert set(tmp_path.iterdir()) == ({source, pack} if outside_link else {source})


def test_kept_pack_disjoint_gaps(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    root = SyntheticDirSpec(
        tuple(
            (
                f"{'junk' if i % 2 == 0 else 'keep'}{i}",
                SyntheticFileSpec(bytes([i]) * (1 if i % 2 == 0 else 90), compression=0),
            )
            for i in range(5)
        )
    )
    build_synthetic_backup(
        source, SyntheticBackupSpec((_folder(root),), plan_uuid="plan", is_encrypted=False)
    )
    options = replace(APPLY, pack_config=PackConfig(max_unused_total=100))
    result = rewrite_backup_set(
        source, "plan", RuleSet.from_patterns(["junk*"]), output_root=out, options=options
    )
    assert result.pack_migration.kept_removed_bytes == 3
    assert result.phase_io["kept_pack_copy"] == PhaseIO(189, 183)
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    assert (out / pack.relative_to(source)).read_bytes() == pack.read_bytes()


@pytest.mark.parametrize("mutation", ["live", "gap", "replace", "source"])
def test_kept_pack_proof_requires_exact_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source, 10 if mutation == "gap" else 0)
    finalize = blobs.BlobMigrator.finalize

    def corrupt(migrator: blobs.BlobMigrator) -> None:
        finalize(migrator)
        assert migrator.root is not None
        target = (source if mutation == "source" else migrator.root) / pack
        if mutation == "replace":
            shutil.copyfile(target, target.with_suffix(".other"))
            target.with_suffix(".other").replace(target)
        else:
            data = bytearray(target.read_bytes())
            data[-1] ^= 1
            target.write_bytes(data)

    monkeypatch.setattr(blobs.BlobMigrator, "finalize", corrupt)
    with pytest.raises(ArqSafetyError, match=r"differs|changed"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("descriptor", "Kept blob descriptor changed"),
        ("source", "Kept pack changed after comparison"),
        ("replace", "changed"),
        ("edit", "changed"),
    ],
)
def test_kept_pack_proof_rechecked_before_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str, error: str
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source, 0)
    check = blobs.KeptPackProof.check_copy
    staging: list[Path] = []

    def capture(
        proof: blobs.KeptPackProof, reader: ObjectReader, root: Path, name: str, io: PhaseIO
    ) -> None:
        check(proof, reader, root, name, io)
        if name == "/" + pack.as_posix():
            staging.append(root)
            if mutation == "descriptor":
                proof.blob_ids[0] = "invalid"
            elif mutation == "source":
                # Same bytes, new version: only a re-stat of the source sees it.
                os.utime(source / pack, ns=(1, 1))

    def mutate(progress: Progress) -> None:
        if progress.phase == "compare" and progress.records_done:
            assert mutation not in ("descriptor", "source")
            target = staging[0] / pack
            if mutation == "replace":
                shutil.copyfile(target, target.with_suffix(".other"))
                target.with_suffix(".other").replace(target)
            else:
                target.write_bytes(b"!" * 90)

    monkeypatch.setattr(blobs.KeptPackProof, "check_copy", capture)
    with pytest.raises((ArqSafetyError, ArqVerificationError), match=error):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY, progress=mutate)
    assert list(tmp_path.iterdir()) == [source]


def test_kept_pack_proof_without_comparison_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source, 0)
    # A skipped readback leaves the proof without a staged version.
    monkeypatch.setattr(blobs.KeptPackProof, "check_copy", lambda *args: None)
    with pytest.raises(ArqVerificationError, match="Kept pack changed after comparison"):
        rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert list(tmp_path.iterdir()) == [source]


def test_kept_pack_proof_descriptors_round_trip() -> None:
    name = "/plan/blobpacks/00/pack.pack"
    locs = [
        BlobLoc("b" * 64, True, True, name, 10, 5, False, 2),
        BlobLoc("a" * 40, True, False, name, 0, 10, True, 1),
        BlobLoc("c" * 64, True, False, name, 15, 0, True, 0),
    ]
    proof = blobs.KeptPackProof((1, 2, 15, 3, 4))
    for size, loc in enumerate(locs):
        proof.add(name, loc, size, b"x" * loc.length)
    proof.sort_by_offset()
    assert list(proof.descriptors(name)) == [(locs[1], 1), (locs[0], 0), (locs[2], 2)]
    assert bytes(proof.digests[:32]) == sha256(b"x" * 10).digest()
    for loc in (replace(locs[0], relative_path="/other"), replace(locs[0], is_packed=False)):
        with pytest.raises(ArqSafetyError, match="exactly"):
            proof.add(name, loc, 0, b"")


def _interleaved_kept_packs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, list[int]], dict[str, bool]]:
    """Folder b is written first but folder a is traversed first.

    Two-blob packs hold [b0, b1], [b2, a0] and [a1, a2]. The middle pack is
    consumed from its end and stays open while the other two packs start.
    Returns the consumed offsets per pack and whether each pack finished
    through its writer.
    """
    source, out = tmp_path / "source", tmp_path / "out"

    def folder(name: str) -> SyntheticFolderSpec:
        files = tuple(
            (f"{name}{i}", SyntheticFileSpec(f"{name}{i}".encode() * 50, compression=0))
            for i in range(3)
        )
        return _folder(
            SyntheticDirSpec(
                (*files, ("remove", SyntheticFileSpec(b"gone", storage="standardobjects")))
            ),
            name,
        )

    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (folder("b"), folder("a")),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=200),
        ),
    )
    consumed: dict[str, list[int]] = {}
    with_writer: dict[str, bool] = {}
    stage = blobs.BlobMigrator._stage_kept_blob
    finish = blobs.BlobMigrator._finish_kept

    def track_stage(
        migrator: blobs.BlobMigrator, name: str, loc: BlobLoc, raw: bytes, size: int
    ) -> None:
        consumed.setdefault(name, []).append(loc.offset)
        stage(migrator, name, loc, raw, size)

    def track_finish(
        migrator: blobs.BlobMigrator, name: str, pack: KeptPack, proof: blobs.KeptPackProof
    ) -> None:
        with_writer[name] = name in migrator._kept_writers
        finish(migrator, name, pack, proof)

    monkeypatch.setattr(blobs.BlobMigrator, "_stage_kept_blob", track_stage)
    monkeypatch.setattr(blobs.BlobMigrator, "_finish_kept", track_finish)
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert result.pack_migration.kept_packs == 3
    assert result.verification is not None
    assert result.verification.passed
    for name in consumed:
        assert (out / name[1:]).read_bytes() == (source / name[1:]).read_bytes()
    return consumed, with_writer


def test_kept_pack_writer_seeks_backwards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    consumed, with_writer = _interleaved_kept_packs(tmp_path, monkeypatch)
    assert all(with_writer.values())
    assert sorted(consumed.values()) == [[0, 100], [0, 100], [100, 0]]


def test_kept_pack_writer_and_fallback_in_one_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(blobs, "_MAX_KEPT_WRITERS", 1)
    consumed, with_writer = _interleaved_kept_packs(tmp_path, monkeypatch)
    # Only the middle pack, opened first and finished last, gets the writer.
    assert {tuple(consumed[name]): writer for name, writer in with_writer.items()} == {
        (100, 0): True,
        (0, 100): False,
    }
    assert list(with_writer.values()).count(False) == 2


@pytest.mark.parametrize("gap", [0, 1024])
def test_kept_pack_phase_io(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gap: int) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    ids = count(1)
    monkeypatch.setattr(blobs, "uuid4", lambda: UUID(int=next(ids)))
    size, packs = 65536, 32
    children = tuple(
        (f"keep{i}", SyntheticFileSpec(bytes([i]) * size, compression=0)) for i in range(packs)
    )
    root = SyntheticDirSpec(
        (*children, ("remove", SyntheticFileSpec(b"gone", storage="standardobjects")))
    )
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=size),
        ),
    )
    for pack in (source / "plan/blobpacks").rglob("*.pack"):
        with pack.open("ab") as stream:
            stream.write(b"!" * gap)

    def metadata(path: Path) -> int:
        return sum(
            p.stat().st_size
            for p in path.rglob("*")
            if p.is_file() and p.suffix != ".pack" and "standardobjects" not in p.parts
        )

    # Count actual range reads, independent of manifest counters. Staged readback
    # and gap comparison use streams, not the blob pipeline.
    pread = os.pread
    reads: list[int] = []

    def track(fd: int, length: int, offset: int) -> bytes:
        data = pread(fd, length, offset)
        reads.append(len(data))
        return data

    monkeypatch.setattr(os, "pread", track)
    manifest = rewrite_backup_set(source, "plan", RULES, output_root=out, options=APPLY)
    assert manifest.pack_migration.kept_packs == packs
    assert manifest.verification is not None
    assert manifest.verification.blobs_checked == packs
    assert reads.count(size) == packs  # only the source traversal
    (tree,) = (source / "plan/treepacks").rglob("*.pack")
    (new_tree,) = (out / "plan/treepacks").rglob("*.pack")
    src_tree, dst_tree = tree.stat().st_size, new_tree.stat().st_size
    live, dead = size * packs, gap * packs
    dst = metadata(out) + dst_tree
    assert manifest.phase_io == {
        "rewrite": PhaseIO(metadata(source) + 2 * src_tree + live, dst),
        "kept_pack_copy": PhaseIO(live + 3 * dead, live + dead),
        "verification": PhaseIO(dst, 0),
        "equivalence": PhaseIO(metadata(source) + src_tree + dst, 0),
    }
    # Previous apply copied every source pack and ran the standalone verification
    # path: full blob reads plus both entire files for every pack with gaps.
    before = {name: io.bytes_read for name, io in manifest.phase_io.items()}
    before["kept_pack_copy"] = live + dead
    before["verification"] += live + (2 * (live + dead) if gap else 0)
    after = {name: io.bytes_read for name, io in manifest.phase_io.items()}
    print(f"gap={gap} before={before} after={after}")
    assert sum(before.values()) - sum(after.values()) == live * (3 if gap else 1)
    reads.clear()
    assert verify_backup_set(out, "plan").passed
    assert reads.count(size) == packs
    assert sum(reads) + metadata(out) == live + dst
    next((out / "plan/blobpacks").rglob("*.pack")).write_bytes(b"?" * (size + gap))
    assert not verify_backup_set(out, "plan").passed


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


def _interleaved(source: Path, fractions: tuple[int, ...]) -> RuleSet:
    children: list[tuple[str, SyntheticFileSpec]] = []
    for i, percent in enumerate(fractions):
        live = bytes([i]) * (100 - percent) * 1000
        junk = bytes([i + 100]) * percent * 1000
        children.extend(
            (
                (f"keep{i}", SyntheticFileSpec(live, compression=0)),
                (f"junk{i}", SyntheticFileSpec(junk, compression=0)),
            )
        )
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(SyntheticDirSpec(tuple(children))),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=100_000),
        ),
    )
    return RuleSet.from_patterns(["junk*"])


def test_pack_diagnostics_counts_distinct_removal_names() -> None:
    name = "/plan/blobpacks/00/Café.pack"
    alias = "/plan/blobpacks/00/CAFE\u0301.PACK"
    other = "/plan/blobpacks/00/other.pack"
    diagnostics = PackDiagnostics({name: 10, other: 20})
    diagnostics.collect({}, {name: set(), alias: set(), other: set()})
    assert diagnostics.packs_with_removals == 2


def test_interleaved_budget_benchmark(tmp_path: Path) -> None:
    source = tmp_path / "source"
    rules = _interleaved(source, (1, 3, 5, 7, 9))
    dry = rewrite_backup_set(source, "plan", rules)
    histogram = dry.pack_migration.dead_fraction_histogram
    assert dry.pack_migration.packs_with_removals == 5
    assert dict(dry.pack_migration.move_reason_counts) == {
        "touched_by_removal": 5,
        "tree_changed": 1,
    }
    assert sum(b.stored_bytes for b in histogram) == dry.source_stored_bytes
    assert [(b.through_percent, b.packs, b.dead_bytes) for b in histogram] == [
        (0, 1, 0),
        (1, 1, 1000),
        (5, 2, 8000),
        (10, 2, 16_000),
    ]
    print("Packs with removals:", dry.pack_migration.packs_with_removals)
    for bucket in histogram:
        print(bucket.to_json_object())
    for budget, kept, dead in (
        (None, 0, 0),
        (0, 0, 0),
        (1, 2, 4000),
        (2, 3, 9000),
        (4, 4, 16_000),
        (5, 5, 25_000),
        (100, 5, 25_000),
    ):
        config = PackConfig(max_unused_total=budget)
        out = tmp_path / str(budget)
        manifest = rewrite_backup_set(
            source, "plan", rules, output_root=out, options=replace(APPLY, pack_config=config)
        )
        stats = manifest.pack_migration
        assert manifest.verification is not None
        assert manifest.verification.passed
        assert manifest.verification.unreferenced_pack_bytes == dead
        assert stats.max_unused_total == budget
        assert stats.dead_fraction_histogram == histogram
        assert stats.kept_packs == kept
        assert stats.kept_removed_bytes == stats.kept_dead_bytes == dead
        assert stats.migrated_packed_bytes == 475_000 - (kept * 100_000 - dead)
        assert any("Removed data retained" in w for w in manifest.warnings) == bool(dead)
        assert PurgeManifest.from_json_str(manifest.to_json_str()) == manifest
        for pack in (source / "plan/blobpacks").rglob("*.pack"):
            assert (out / pack.relative_to(source)).exists() == (pack.read_bytes()[0] < kept)
        print(
            f"budget={budget} kept={kept} dead={dead} "
            f"new={stats.migrated_packed_bytes + stats.output_tree_bytes} "
            f"copied={stats.kept_pack_bytes} total={manifest.output_stored_bytes}"
        )


@pytest.mark.parametrize(
    ("total", "per_pack", "keep"),
    [(9, 100, False), (10, 10, True), (100, 9, False), (100, 0, False)],
)
def test_budget_includes_existing_gaps(
    tmp_path: Path, total: int, per_pack: int, *, keep: bool
) -> None:
    source = tmp_path / "source"
    root = SyntheticDirSpec(
        (
            ("keep", SyntheticFileSpec(b"k" * 90, compression=0)),
            ("remove", SyntheticFileSpec((b"x" * 3, b"x" * 3), compression=0)),
        )
    )
    build_synthetic_backup(
        source, SyntheticBackupSpec((_folder(root),), plan_uuid="plan", is_encrypted=False)
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    with pack.open("ab") as f:
        f.write(b"g" * 7)
    config = PackConfig(max_unused_total=total, max_unused_percent=per_pack)
    result = rewrite_backup_set(source, "plan", RULES, options=RewriteOptions(pack_config=config))
    assert result.pack_migration.kept_removed_bytes == (3 if keep else 0)
    assert result.pack_migration.kept_dead_bytes == (10 if keep else 0)


def test_total_cli_requires_source_proof(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, out, live = tmp_path / "source", tmp_path / "out", tmp_path / "live"
    _interleaved(source, (5,))
    shutil.copytree(source, live)
    args = ["--plan-uuid", "plan", "--source-root", str(source), "--exclude", "junk*"]
    limit = ["--max-unused-total", "5"]
    for bad in ("-1", "101", "0.5"):
        assert main(["rewrite", *args, "--max-unused-total", bad]) == 2
    assert main(["rewrite", *args, *limit]) == 0
    summary = capsys.readouterr()
    assert "Moved packs (tree_changed): 1" in summary.out
    assert "packs with removals: 1" in summary.out
    assert "through 5%: packs=1 stored_bytes=100000 dead_bytes=5000" in summary.out
    assert "Warning: Removed data retained" in summary.err
    assert main(["rewrite", *args, *limit, "--apply", "--output-root", str(out), "--json"]) == 0
    result = capsys.readouterr()
    assert "Warning: Removed data retained" in result.err
    assert PurgeManifest.from_json_str(result.out).pack_migration.kept_removed_bytes == 5000
    assert not verify_backup_set(out, "plan", max_unused_total=5).passed
    check = ["verify", *args, "--target-root", str(out)]
    fresh = ["check-fresh", *args, "--live-root", str(live), "--new-root", str(out)]
    assert main([*check, "--strict-storage"]) != 0
    for command in (check, fresh):
        assert main([*command, "--max-unused-total", "4"]) != 0
        assert main([*command, *limit]) == 0
    (pack,) = (out / "plan/blobpacks").rglob("*.pack")
    pack.write_bytes(pack.read_bytes()[:-1] + b"!")
    assert main([*check, *limit]) != 0


def test_independent_removed_accounting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    rules = _interleaved(source, (5,))
    options = replace(APPLY, pack_config=PackConfig(max_unused_total=5))
    rewrite_backup_set(source, "plan", rules, options=options, output_root=out)
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    name = "/" + pack.relative_to(source).as_posix()
    bad = {name: KeptPack(100_000, 5000, [(0, 95_000)], removed_bytes=4999)}
    monkeypatch.setattr(verify, "plan_packs", lambda *args: bad)
    report = verify_backup_set(out, "plan", source_root=source, rules=rules, max_unused_total=5)
    assert not report.passed
    assert any("accounting mismatch" in e for e in report.errors)
    monkeypatch.setattr(rewriter, "plan_packs", lambda *args: bad)
    with pytest.raises(ArqSafetyError, match="accounting mismatch"):
        rewrite_backup_set(source, "plan", rules, options=options, output_root=tmp_path / "unsafe")
    assert not (tmp_path / "unsafe").exists()


def test_removal_audit_requires_retained_shared_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    pack = _with_gap(source)
    config = PackConfig(max_unused_total=100)
    inventory = read_inventory(source, "plan", None)
    with closing(ObjectReader(source, "plan", inventory.config, None)) as reader:
        planned = plan_packs(reader, inventory, RuleSet.from_patterns(["duplicate"]), config)
    assert planned["/" + pack.as_posix()].shared
    # The plan assumes "keep" is retained, but neither owner survives the actual rules.
    monkeypatch.setattr(rewriter, "plan_packs", lambda *args: planned)
    with pytest.raises(ArqSafetyError, match="Missing retained owner of a shared object"):
        rewrite_backup_set(
            source,
            "plan",
            RuleSet.from_patterns(["keep", "duplicate"]),
            output_root=out,
            options=replace(APPLY, pack_config=config),
        )
    assert not out.exists()


def test_verify_rejects_missing_planned_dead_pack(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    _with_gap(source)
    inventory = read_inventory(source, "plan", None)
    with closing(ObjectReader(source, "plan", inventory.config, None)) as reader:
        planned = plan_packs(reader, inventory, RULES, PackConfig(max_unused_total=100))
        dead_packs = {name: pack for name, pack in planned.items() if pack.dead}
        assert len(dead_packs) == 1
        # A stricter rewrite leaves no packs with dead bytes at all.
        clean = rewrite_backup_set(
            source,
            "plan",
            RULES,
            output_root=out,
            options=replace(APPLY, pack_config=PackConfig(max_unused_total=0)),
        )
        assert clean.verification is not None
        assert clean.verification.passed
        assert clean.verification.unreferenced_pack_bytes == 0
        report = verify_backup_set(
            out, "plan", max_unused_total=100, _planned_packs=(reader, dead_packs)
        )
    assert not report.passed
    assert report.errors == ("Unexpected set of packs with dead bytes",)


def test_rewrite_rechecks_unused_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source"
    pack = _with_gap(source)
    bad_plan = {"/" + pack.as_posix(): KeptPack(100, 10, [(0, 90)])}
    monkeypatch.setattr(rewriter, "plan_packs", lambda *args: bad_plan)
    # Dry runs cannot rely on staged output verification to catch an over-budget plan.
    options = RewriteOptions(pack_config=PackConfig(max_unused_total=0))
    with pytest.raises(ArqSafetyError, match="Output exceeds total unused pack budget"):
        rewrite_backup_set(source, "plan", RULES, options=options)


def test_budget_estimate_is_conservative_when_moved_trees_deduplicate(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    common = SyntheticFileSpec(b"k" * 90, compression=0)
    removed = SyntheticFileSpec(b"junk", storage="standardobjects")
    base = _folder(SyntheticDirSpec((("keep", common), ("remove", removed))))
    other = _folder(SyntheticDirSpec((("keep", common),)), "other")
    build_synthetic_backup(
        source, SyntheticBackupSpec((base, other), plan_uuid="plan", is_encrypted=False)
    )
    (pack,) = (source / "plan/blobpacks").rglob("*.pack")
    with pack.open("ab") as stream:
        stream.write(b"g" * 10)
    # The two roots share a moved pack and become identical after removal. The
    # estimate cannot rely on either root's source length: only 90 live data
    # bytes and 10 gap bytes count toward its packed size.
    config = PackConfig(max_unused_total=10)
    result = rewrite_backup_set(
        source, "plan", RULES, output_root=out, options=replace(APPLY, pack_config=config)
    )
    stats = result.pack_migration
    assert stats.tree_dedup_hits == stats.output_trees_written == 1
    assert result.verification is not None
    assert result.verification.passed
    assert result.verification.unreferenced_pack_bytes == stats.kept_dead_bytes == 10
    estimated_packed = 100
    actual_packed = sum(p.stat().st_size for p in out.rglob("*.pack"))
    assert actual_packed > estimated_packed
    estimated_unused = stats.kept_dead_bytes * 100 / estimated_packed
    assert stats.kept_dead_bytes * 100 / actual_packed < 9 < estimated_unused == 10
    stricter = RewriteOptions(pack_config=replace(config, max_unused_total=9))
    assert (
        rewrite_backup_set(source, "plan", RULES, options=stricter).pack_migration.kept_dead_bytes
        == 0
    )


def test_shared_and_removed_only_ranges(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    common = SyntheticFileSpec(b"k" * 90, compression=0)
    base = _folder(SyntheticDirSpec((("keep", common),)))
    dropped = _folder(
        SyntheticDirSpec(
            (
                ("shared", common),
                ("unique", SyntheticFileSpec(b"x" * 5, compression=0)),
                ("whole", SyntheticFileSpec(b"y" * 50, compression=0)),
            )
        ),
        "later",
    )
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (base, dropped),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=100, tree_pack_target_bytes=1),
        ),
    )
    rules = RuleSet.from_patterns([], drop_folder_uuids=["later"])
    result = rewrite_backup_set(
        source,
        "plan",
        rules,
        options=replace(APPLY, pack_config=PackConfig(max_unused_total=100)),
        output_root=out,
    )
    stats = result.pack_migration
    assert stats.kept_removed_bytes == stats.kept_dead_bytes == 5
    assert stats.packs_with_removals == 3
    assert stats.kept_packs == 2
    last = stats.dead_fraction_histogram[-1]
    assert last.through_percent == 100
    assert last.packs == 2
    assert last.dead_bytes == last.stored_bytes > 50
    assert verify_backup_set(
        out, "plan", rules=rules, source_root=source, max_unused_total=100
    ).passed


@pytest.mark.parametrize("remove_first", [True, False])
def test_shared_removed_tree_is_live_in_both_visit_orders(
    tmp_path: Path, *, remove_first: bool
) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    shared = SyntheticDirSpec((("file", SyntheticFileSpec(b"shared")),))
    children = (("remove", shared), ("keep", shared))
    root = SyntheticDirSpec(children if remove_first else children[::-1])
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(tree_pack_target_bytes=1),
        ),
    )
    inventory = read_inventory(source, "plan", None)
    (doc,) = inventory.folders[0].records.values()
    loc = doc.node.tree_blob_loc
    assert loc is not None
    with closing(ObjectReader(source, "plan", inventory.config, None)) as reader:
        ((first_name, first), (_, second)) = decode_tree(reader.plaintext(loc)).children
    assert first_name == ("remove" if remove_first else "keep")
    assert first.tree_blob_loc == second.tree_blob_loc
    assert first.tree_blob_loc is not None
    assert first.tree_blob_loc.relative_path is not None
    pack = Path(first.tree_blob_loc.relative_path[1:])
    # Also exercise independent source verification for this kept tree pack.
    with (source / pack).open("ab") as stream:
        stream.write(b"g")
    options = replace(APPLY, pack_config=PackConfig(max_unused_total=100))
    result = rewrite_backup_set(source, "plan", RULES, output_root=out, options=options)
    assert result.folders[0].dirs_removed == 1
    assert result.pack_migration.kept_dead_bytes == 1
    assert result.pack_migration.kept_removed_bytes == 0
    assert (out / pack).read_bytes() == (source / pack).read_bytes()
    assert verify_backup_set(
        out, "plan", rules=RULES, source_root=source, max_unused_total=100
    ).passed


def test_greedy_fraction_not_dead_size(tmp_path: Path) -> None:
    # 90 dead in 1000 vs 50 dead in 100. Greedy order must keep the first, not the second.
    source = tmp_path / "source"
    root = SyntheticDirSpec(
        (
            ("keep", SyntheticFileSpec(b"k" * 910, compression=0)),
            ("junk1", SyntheticFileSpec(b"j" * 90, compression=0)),
            ("small", SyntheticFileSpec(b"s" * 50, compression=0)),
            ("junk2", SyntheticFileSpec(b"x" * 50, compression=0)),
        )
    )
    build_synthetic_backup(
        source,
        SyntheticBackupSpec(
            (_folder(root),),
            plan_uuid="plan",
            is_encrypted=False,
            pack_config=PackConfig(blob_pack_target_bytes=1000),
        ),
    )
    config = PackConfig(max_unused_percent=100, max_unused_total=9)
    result = rewrite_backup_set(
        source, "plan", RuleSet.from_patterns(["junk*"]), options=RewriteOptions(pack_config=config)
    )
    assert result.pack_migration.kept_pack_bytes == 1000
    assert result.pack_migration.kept_dead_bytes == 90


def test_removed_tree_acl_and_xattr_in_kept_packs(tmp_path: Path) -> None:
    source, out = tmp_path / "source", tmp_path / "out"
    base = _folder(SyntheticDirSpec((("keep", SyntheticFileSpec(b"k")),)))
    dropped = _folder(
        SyntheticDirSpec((("gone", SyntheticFileSpec(b"junk", acl=b"acl", xattrs=(b"attr",))),)),
        "later",
    )
    build_synthetic_backup(
        source, SyntheticBackupSpec((base, dropped), plan_uuid="plan", password="test")
    )
    rules = RuleSet.from_patterns([], drop_folder_uuids=["later"])
    inventory = read_inventory(source, "plan", "test")
    (doc,) = inventory.folders[1].records.values()
    loc = doc.node.tree_blob_loc
    assert loc is not None
    with closing(ObjectReader(source, "plan", inventory.config, inventory.keyset)) as reader:
        ((_, child),) = decode_tree(reader.plaintext(loc)).children
    assert child.acl_blob_loc is not None
    dead = (
        loc.length
        + child.acl_blob_loc.length
        + sum(item.length for item in (*child.data_blob_locs, *child.xattrs_blob_locs))
    )
    options = replace(APPLY, pack_config=PackConfig(max_unused_total=100, max_unused_percent=100))
    result = rewrite_backup_set(
        source, "plan", rules, options=options, output_root=out, password="test"
    )
    assert result.pack_migration.kept_packs == 2
    assert result.pack_migration.kept_removed_bytes == dead
    assert result.verification is not None
    assert result.verification.unreferenced_pack_bytes == dead
    assert verify_backup_set(
        out,
        "plan",
        source_root=source,
        password="test",
        rules=rules,
        max_unused_percent=100,
        max_unused_total=100,
    ).passed
