import tracemalloc
from pathlib import Path

from arq_purge.rewriter import RewriteOptions, rewrite_backup_set_detailed
from arq_purge.rules import RuleSet
from arq_purge.synthetic import (
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
)


def test_many_unique_snapshots(tmp_path: Path) -> None:
    snapshots = tuple(
        SyntheticSnapshotSpec(
            1700000000 + i,
            SyntheticDirSpec(
                tuple(
                    (
                        f"dir{j}",
                        SyntheticDirSpec(
                            (
                                ("keep", SyntheticFileSpec(f"{i}-{j}".encode())),
                                ("remove", SyntheticFileSpec(b"old")),
                            )
                        ),
                    )
                    for j in range(32)
                )
            ),
        )
        for i in range(48)
    )
    folder = SyntheticFolderSpec("folder", "/base", "base", snapshots)
    built = build_synthetic_backup(
        tmp_path / "source", SyntheticBackupSpec((folder,), is_encrypted=False)
    )
    rules = RuleSet.from_patterns(["remove"])
    tracemalloc.start()
    try:
        result = rewrite_backup_set_detailed(
            built.root, built.plan_uuid, rules, options=RewriteOptions(collect_removed_paths=True)
        )
        print("Dry-run peak bytes:", tracemalloc.get_traced_memory()[1])
    finally:
        tracemalloc.stop()
    assert len(result.removed_paths) == 32
    assert result.manifest.pack_migration.migrated_packed_blobs == 48 * 32


def test_descending_pack_claims(tmp_path: Path) -> None:
    from time import perf_counter

    from arq_purge.blobs import ObjectReader
    from arq_purge.model import BackupConfig, BlobLoc

    reader = ObjectReader(tmp_path, "plan", BackupConfig("test", "test", False, 2), None)
    path = "/plan/blobpacks/00/data.pack"
    start = perf_counter()
    for offset in reversed(range(50_000)):
        reader.claim(BlobLoc("id", True, False, path.encode().decode(), offset, 1, False, 0))
    # A descending traversal must only append, not shift the existing entries.
    intervals = reader.ranges[path]
    assert intervals[0][0] == 49_999
    assert intervals[-1][0] == 0
    reader.validate_ranges()
    print("50k descending claims + validation seconds:", perf_counter() - start)
    assert intervals == [(i, i + 1) for i in range(50_000)]
    assert len({id(loc.relative_path) for loc in reader.claims.values()}) == 1


def test_protected_subtree_walk_cost(tmp_path: Path) -> None:
    """Time a roots-only dry run with and without protecting removed descendants."""
    from time import perf_counter

    def package(snapshot: int, index: int) -> SyntheticDirSpec:
        return SyntheticDirSpec(
            tuple(
                (f"f{k}", SyntheticFileSpec(f"{snapshot}-{index}-{k}".encode())) for k in range(16)
            )
        )

    snapshots = tuple(
        SyntheticSnapshotSpec(
            1700000000 + i,
            SyntheticDirSpec(
                (
                    ("keep", SyntheticFileSpec(str(i).encode())),
                    (
                        "node_modules",
                        SyntheticDirSpec(
                            tuple((f"pkg{j}", package(i if j < 8 else 0, j)) for j in range(16))
                        ),
                    ),
                )
            ),
        )
        for i in range(16)
    )
    folder = SyntheticFolderSpec("home", "/Users/mac/src/repo", "repo", snapshots)
    built = build_synthetic_backup(
        tmp_path / "source", SyntheticBackupSpec((folder,), is_encrypted=False)
    )
    shipped = RuleSet.from_file(Path(__file__).resolve().parents[1] / "rules/protected-paths.txt")
    patterns = tuple(rule.raw_pattern for rule in shipped.rules)
    for protected, descendants in ((False, False), (True, False), (True, True)):
        rules = RuleSet.from_patterns(
            ["node_modules/"], protected_patterns=patterns if protected else ()
        )
        options = RewriteOptions(collect_removed_paths=True, removed_report_descendants=descendants)
        tracemalloc.start()
        try:
            start = perf_counter()
            result = rewrite_backup_set_detailed(
                built.root, built.plan_uuid, rules, options=options
            )
            elapsed = perf_counter() - start
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        print(f"{protected=} {descendants=} {elapsed=:.3f}s {peak=} bytes")
        assert len(result.removed_paths) == (1 + 16 + 16 * 16 if descendants else 1)
        assert all(entry.snapshots == 16 for entry in result.removed_paths)
