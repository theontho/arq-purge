"""End-to-end acceptance matrix and CLI tests on synthetic Arq 7 datasets."""

from __future__ import annotations

import io
from contextlib import closing
from pathlib import Path

import pytest

from arq_purge import storage
from arq_purge.blobs import ObjectReader, PackConfig
from arq_purge.cli import main
from arq_purge.errors import ArqSafetyError, ArqVerificationError
from arq_purge.format import decode_tree, parse_json_strict, require_list, require_object
from arq_purge.model import Node, SparseHole, TreeVersion
from arq_purge.report import PurgeManifest
from arq_purge.rewriter import RewriteOptions, rewrite_backup_set
from arq_purge.rules import LogicalPath, RuleSet
from arq_purge.synthetic import (
    DEFAULT_PLAN_UUID,
    MAIN_FOLDER_UUID,
    SNAPSHOT_2022_TS,
    SNAPSHOT_2024_TS,
    SNAPSHOT_2026_TS,
    STRAY_DMG_FOLDER_UUID,
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_realistic_bloat_dataset,
    build_synthetic_backup,
)
from arq_purge.verify import check_fresh, read_inventory, verify_backup_set

BLOAT_PATTERNS: tuple[str, ...] = (
    "/Applications/*.app",
    "/opt/homebrew",
    "**/HUAQ24HBR6.dev.orbstack",
    "/Users/mac/src/*/out",
    "wt-*/",
    ".venv*",
    "node_modules",
    ".cache",
    "/Users/mac/Library/pnpm",
    "/Users/mac/Library/Daemon Containers",
)


def _extract_snapshot_files(
    root: Path,
    plan_uuid: str,
    folder_uuid: str,
    password: str | None,
) -> dict[int, dict[str, tuple[Node, bytes]]]:
    """Read every snapshot in a folder and map creation_date -> {abs_path: (Node, bytes)}."""
    inventory = read_inventory(root, plan_uuid, password)
    reader = ObjectReader(
        root,
        plan_uuid,
        inventory.config,
        inventory.keyset,
        additional_unpacked_dirs=inventory.additional_unpacked_dirs,
    )
    snapshots: dict[int, dict[str, tuple[Node, bytes]]] = {}

    def walk(node: Node, logical: LogicalPath, out: dict[str, tuple[Node, bytes]]) -> None:
        assert node.tree_blob_loc is not None
        tree = decode_tree(reader.plaintext(node.tree_blob_loc))
        for name, child in tree.children:
            child_path = logical.child(name)
            abs_str = "/" + "/".join(child_path.absolute)
            if child.is_tree:
                if not child.deleted:
                    walk(child, child_path, out)
            elif not child.deleted:
                payload = b"".join(reader.plaintext(loc) for loc in child.data_blob_locs)
                for xattr_loc in child.xattrs_blob_locs:
                    reader.plaintext(xattr_loc)
                if child.acl_blob_loc is not None:
                    reader.plaintext(child.acl_blob_loc)
                out[abs_str] = (child, payload)

    with closing(reader):
        for folder in inventory.folders:
            if folder.uuid != folder_uuid:
                continue
            for doc in folder.records.values():
                if doc.node.acl_blob_loc is not None:
                    reader.plaintext(doc.node.acl_blob_loc)
                for xattr_loc in doc.node.xattrs_blob_locs:
                    reader.plaintext(xattr_loc)
                files: dict[str, tuple[Node, bytes]] = {}
                walk(doc.node, LogicalPath.from_local_path(doc.local_path), files)
                snapshots[int(doc.creation_date)] = files
    return snapshots


@pytest.mark.parametrize("tree_version", [3, 4])
def test_realistic_bloat_matrix(tmp_path: Path, tree_version: TreeVersion) -> None:
    source = tmp_path / "source"
    output = tmp_path / "output"
    password = "matrix-secret-password"

    built = build_realistic_bloat_dataset(source, password=password, tree_version=tree_version)
    assert password not in repr(built)
    assert password not in repr(SyntheticBackupSpec(folders=(), password=password))
    rules = RuleSet.from_patterns(
        BLOAT_PATTERNS,
        drop_folder_uuids=[STRAY_DMG_FOLDER_UUID],
    )

    # Dry-run writes zero files.
    dry_manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=output,
        password=password,
        options=RewriteOptions(dry_run=True),
    )
    assert dry_manifest.mode == "dry_run"
    assert not output.exists()
    assert list(tmp_path.iterdir()) == [source]

    # Apply rewrite into fresh output root.
    manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=output,
        password=password,
        options=RewriteOptions(dry_run=False),
    )
    assert manifest.mode == "apply"
    assert manifest.verification is not None
    assert manifest.verification.passed
    assert manifest.verification.excluded_paths_found == 0
    assert manifest.verification.orphan_files_found == 0
    assert manifest.folders == dry_manifest.folders

    # Independent verification passes with rules and without source access.
    report = verify_backup_set(output, built.plan_uuid, password=password, rules=rules)
    assert report.passed
    assert report.records_checked == 3
    assert report.orphan_files_found == 0
    assert report.excluded_paths_found == 0

    # Stray DMG folder and source orphans were NOT copied.
    assert not (output / built.plan_uuid / "backupfolders" / STRAY_DMG_FOLDER_UUID).exists()
    assert not (output / built.plan_uuid / "standardobjects/ff/deadbeef0000orphan").exists()
    assert not (output / built.plan_uuid / "blobpacks/ff/deadbeef0000orphan.pack").exists()
    assert (output / built.plan_uuid / "keyset_history/00001/encryptedkeyset.dat").is_file()

    # Check every snapshot's files byte-for-byte.
    snapshots = _extract_snapshot_files(output, built.plan_uuid, MAIN_FOLDER_UUID, password)
    assert set(snapshots.keys()) == {SNAPSHOT_2022_TS, SNAPSHOT_2024_TS, SNAPSHOT_2026_TS}

    # Historical personal file deleted before 2026 survives in 2022 & 2024!
    expected_tax = b"%PDF-1.7\n2022 Tax Return - Important Historical Record\n%%EOF\n"
    assert snapshots[SNAPSHOT_2022_TS]["/Users/mac/Documents/tax-2022.pdf"][1] == expected_tax
    assert snapshots[SNAPSHOT_2024_TS]["/Users/mac/Documents/tax-2022.pdf"][1] == expected_tax
    assert "/Users/mac/Documents/tax-2022.pdf" not in snapshots[SNAPSHOT_2026_TS]

    expected_shared = b"SHARED-BLOB-BETWEEN-KEPT-AND-PURGED-0123456789" * 64
    expected_band0 = b"BAND0-CHUNK0-" * 256 + b"BAND0-CHUNK1-" * 256 + b"BAND0-CHUNK2-" * 256
    expected_jpg = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 32 + b"\xff\xd9"

    for ts, year in (
        (SNAPSHOT_2022_TS, 2022),
        (SNAPSHOT_2024_TS, 2024),
        (SNAPSHOT_2026_TS, 2026),
    ):
        files = snapshots[ts]
        assert files["/Users/mac/Documents/empty.txt"][1] == b""
        assert files["/Users/mac/Documents/shared-reference.bin"][1] == expected_shared
        assert files["/Users/mac/Pictures/family.jpg"][1] == expected_jpg
        assert (
            files["/Users/mac/Library/Application Support/Firefox/profiles.ini"][1]
            == b"[Profile0]\nName=default\nPath=Profiles/abc\n"
        )
        assert (
            files["/Users/mac/.claude/projects/chat.jsonl"][1]
            == f'{{"year":{year},"msg":"session log"}}\n'.encode()
        )
        assert (
            files["/Users/mac/src/myrepo/main.py"][1]
            == f'"""My repo main ({year})."""\nprint("hello from {year}")\n'.encode()
        )
        assert (
            files["/Users/mac/src/myrepo/README.md"][1]
            == b"# My Repo\n\nKept sibling documentation.\n"
        )
        band_node, band_bytes = files[
            "/Users/mac/Pictures/sparsebundles/Target.sparsebundle/bands/0"
        ]
        assert band_bytes == expected_band0
        assert len(band_node.data_blob_locs) == 3
        if tree_version == 4:
            assert band_node.v4_ext is not None
            assert band_node.v4_ext.has_document_id is True
            assert band_node.v4_ext.document_id == 4242
            assert band_node.v4_ext.is_sparse is True
            assert band_node.v4_ext.sparse_logical_size == 32768
            assert band_node.v4_ext.holes == (
                SparseHole(4096, 8192),
                SparseHole(16384, 4096),
            )

        # Zero excluded paths exist in any snapshot.
        for path_str in files:
            assert not path_str.startswith("/Applications/")
            assert not path_str.startswith("/opt/homebrew")
            assert "/out/" not in path_str
            assert "/wt-1234/" not in path_str
            assert "/.venv-local/" not in path_str
            assert "/node_modules/" not in path_str
            assert "/.cache/" not in path_str
            assert "HUAQ24HBR6.dev.orbstack" not in path_str
            assert "/Library/pnpm/" not in path_str
            assert "/Library/Daemon Containers/" not in path_str

    # Verify backupRecordErrors filtered purged paths & descendants while keeping personal error.
    out_inventory = read_inventory(output, built.plan_uuid, password)
    assert len(out_inventory.folders) == 1
    for doc in out_inventory.folders[0].records.values():
        retained = require_list(doc.original["backupRecordErrors"], "backupRecordErrors")
        assert doc.original["errorCount"] == 1
        assert len(retained) == 1
        entry = require_object(retained[0], "error")
        assert entry["localPath"] == "/Users/mac/Documents/unreadable.pdf"


def _myrepo_subtree() -> SyntheticDirSpec:
    return SyntheticDirSpec(
        children=(
            (
                "src",
                SyntheticDirSpec(
                    children=(
                        (
                            "myrepo",
                            SyntheticDirSpec(
                                children=(
                                    ("main.py", SyntheticFileSpec(data=b"keep\n")),
                                    (
                                        "out",
                                        SyntheticDirSpec(
                                            children=(("build.o", SyntheticFileSpec(data=b"drop")),)
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
        )
    )


@pytest.mark.parametrize(
    ("local_path", "sub_tree"),
    [
        (
            "/",
            SyntheticDirSpec(
                children=(("Users", SyntheticDirSpec(children=(("mac", _myrepo_subtree()),))),)
            ),
        ),
        (
            "/Users",
            SyntheticDirSpec(children=(("mac", _myrepo_subtree()),)),
        ),
        (
            "/Users/mac",
            _myrepo_subtree(),
        ),
    ],
)
def test_folder_root_equivalence(
    tmp_path: Path, local_path: str, sub_tree: SyntheticDirSpec
) -> None:
    source = tmp_path / "source"
    output = tmp_path / "output"
    folder_uuid = "cccccccc-1111-2222-3333-444444444444"
    spec = SyntheticBackupSpec(
        folders=(
            SyntheticFolderSpec(
                folder_uuid=folder_uuid,
                local_path=local_path,
                name="root-equiv",
                snapshots=(SyntheticSnapshotSpec(creation_date=SNAPSHOT_2026_TS, root=sub_tree),),
            ),
        ),
        is_encrypted=False,
        password=None,
        tree_version=3,
    )
    built = build_synthetic_backup(source, spec)
    rules = RuleSet.from_patterns(["/Users/mac/src/*/out"])

    manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=output,
        options=RewriteOptions(dry_run=False),
    )
    assert manifest.verification is not None
    assert manifest.verification.passed
    assert manifest.folders[0].dirs_removed == 1

    snapshots = _extract_snapshot_files(output, built.plan_uuid, folder_uuid, None)
    files = snapshots[SNAPSHOT_2026_TS]
    assert set(files.keys()) == {"/Users/mac/src/myrepo/main.py"}
    assert files["/Users/mac/src/myrepo/main.py"][1] == b"keep\n"


@pytest.mark.parametrize("tree_version", [1, 2])
def test_synthetic_tree_v1_and_v2_roundtrip(tmp_path: Path, tree_version: TreeVersion) -> None:
    source = tmp_path / "source"
    output = tmp_path / "output"
    built = build_realistic_bloat_dataset(
        source,
        password="v12-password",
        tree_version=tree_version,
    )
    rules = RuleSet.from_patterns(BLOAT_PATTERNS, drop_folder_uuids=[STRAY_DMG_FOLDER_UUID])
    manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=output,
        password="v12-password",
        options=RewriteOptions(dry_run=False),
    )
    assert manifest.verification is not None
    assert manifest.verification.passed
    snapshots = _extract_snapshot_files(output, built.plan_uuid, MAIN_FOLDER_UUID, "v12-password")
    assert "/Users/mac/Documents/tax-2022.pdf" in snapshots[SNAPSHOT_2022_TS]
    assert "/Users/mac/src/myrepo/main.py" in snapshots[SNAPSHOT_2026_TS]


def test_sha1_and_unencrypted_synthetic(tmp_path: Path) -> None:
    source = tmp_path / "source"
    output = tmp_path / "output"
    built = build_realistic_bloat_dataset(
        source,
        password=None,
        tree_version=3,
        blob_identifier_type=1,
    )
    assert not built.is_encrypted
    assert built.blob_identifier_type == 1

    rules = RuleSet.from_patterns(BLOAT_PATTERNS, drop_folder_uuids=[STRAY_DMG_FOLDER_UUID])
    manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=output,
        options=RewriteOptions(dry_run=False),
    )
    assert manifest.verification is not None
    assert manifest.verification.passed


def test_synthetic_refuses_managed_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    managed_roots = (tmp_path / "managed", tmp_path / "nas")
    monkeypatch.setattr(storage, "_MANAGED", managed_roots)
    for root in managed_roots:
        root.mkdir()
        with pytest.raises(ArqSafetyError, match="managed"):
            build_realistic_bloat_dataset(root / "fake")


def _source_inventory(root: Path) -> dict[Path, tuple[int, int, int, int, bytes | None]]:
    inventory: dict[Path, tuple[int, int, int, int, bytes | None]] = {}
    for path in (root, *root.rglob("*")):
        info = path.stat()
        inventory[path.relative_to(root)] = (
            info.st_size,
            info.st_nlink,
            info.st_mtime_ns,
            info.st_ctime_ns,
            path.read_bytes() if path.is_file() else None,
        )
    return inventory


@pytest.mark.parametrize("command", ["inspect", "rewrite", "verify", "generate-synthetic"])
@pytest.mark.parametrize("args", [("--password", "secret123"), ("--password=secret123",)])
def test_plaintext_password_redacted(
    command: str, args: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([command, *args]) == 2
    captured = capsys.readouterr()
    assert "secret123" not in captured.out + captured.err


def test_manifest_preflight_and_publish_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    build_realistic_bloat_dataset(source, password=None)
    before = _source_inventory(source)
    args = [
        "rewrite",
        "--source-root",
        str(source),
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
        "--exclude",
        "node_modules",
        "--output-root",
        str(output),
        "--manifest-out",
    ]
    report = tmp_path / "manifest.json"
    for mode in ([], ["--dry-run"]):
        assert main([*args, str(report), *mode]) == 0
        assert PurgeManifest.from_json_str(report.read_text()).mode == "dry_run"
        assert not output.exists()
        report.unlink()
    managed = tmp_path / "managed"
    managed.mkdir()
    monkeypatch.setattr(storage, "_MANAGED", (managed,))
    report.write_bytes(b"existing")
    for unsafe in (report, source / "report", output / "report", output, managed / "report"):
        assert main([*args, str(unsafe), "--dry-run"]) == 2
        assert main([*args, str(unsafe), "--apply"]) == 2
        assert not output.exists()
    assert report.read_bytes() == b"existing"
    assert _source_inventory(source) == before
    report.unlink()

    def fail(path: Path) -> None:
        raise OSError("injected")

    monkeypatch.setattr("arq_purge.cli.atomic_writer", fail)
    assert main([*args, str(report), "--apply"]) == 1
    assert "already published" in capsys.readouterr().err
    assert output.is_dir()
    assert not report.exists()
    assert _source_inventory(source) == before


def test_cli_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_pw = "cli-super-secret-pass-9876"
    monkeypatch.setenv("ARQ_TEST_PW", secret_pw)

    source = tmp_path / "synth_source"
    output = tmp_path / "rewritten"
    manifest_path = tmp_path / "manifest.json"
    rules_file = tmp_path / "rules.txt"
    rules_file.write_text("\n".join(BLOAT_PATTERNS[:-1]) + "\n", encoding="utf-8")

    # 1. generate-synthetic
    rc = main(
        [
            "generate-synthetic",
            "--output-root",
            str(source),
            "--tree-version",
            "3",
            "--password-env",
            "ARQ_TEST_PW",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert secret_pw not in captured.out
    assert secret_pw not in captured.err
    gen_json = require_object(parse_json_strict(captured.out))
    assert gen_json["plan_uuid"] == DEFAULT_PLAN_UUID
    assert gen_json["is_encrypted"] is True
    assert gen_json["tree_version"] == 3

    # 2. inspect (--json and human)
    rc = main(
        [
            "inspect",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--password-env",
            "ARQ_TEST_PW",
            "--json",
        ]
    )
    assert rc == 0
    insp_json = require_object(parse_json_strict(capsys.readouterr().out))
    assert insp_json["total_records"] == 4

    rc = main(
        [
            "inspect",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--password-env",
            "ARQ_TEST_PW",
        ]
    )
    assert rc == 0
    assert DEFAULT_PLAN_UUID in capsys.readouterr().out

    before = _source_inventory(source)
    # 3. rewrite --dry-run writes zero files
    rc = main(
        [
            "rewrite",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--rules-file",
            str(rules_file),
            "--exclude",
            BLOAT_PATTERNS[-1],
            "--drop-folder",
            STRAY_DMG_FOLDER_UUID,
            "--output-root",
            str(output),
            "--dry-run",
            "--password-env",
            "ARQ_TEST_PW",
        ]
    )
    assert rc == 0
    dry_out = capsys.readouterr().out
    assert "Mode: dry_run" in dry_out
    assert not output.exists()

    assert _source_inventory(source) == before

    # 4. rewrite --apply without --output-root fails with exit code 2
    rc = main(
        [
            "rewrite",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--rules-file",
            str(rules_file),
            "--apply",
            "--password-env",
            "ARQ_TEST_PW",
        ]
    )
    assert rc == 2
    assert "--apply requires --output-root" in capsys.readouterr().err

    # 5. rewrite --apply using --password-stdin and --manifest-out
    monkeypatch.setattr("sys.stdin", io.StringIO(secret_pw + "\n"))
    rc = main(
        [
            "rewrite",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--rules-file",
            str(rules_file),
            "--exclude",
            BLOAT_PATTERNS[-1],
            "--drop-folder",
            STRAY_DMG_FOLDER_UUID,
            "--output-root",
            str(output),
            "--apply",
            "--manifest-out",
            str(manifest_path),
            "--password-stdin",
            "--json",
        ]
    )
    assert rc == 0
    assert _source_inventory(source) == before
    apply_cap = capsys.readouterr()
    assert secret_pw not in apply_cap.out
    assert secret_pw not in apply_cap.err
    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert secret_pw not in manifest_text
    parsed_manifest = PurgeManifest.from_json_str(manifest_text)
    assert parsed_manifest.mode == "apply"
    assert parsed_manifest.verification is not None
    assert parsed_manifest.verification.passed

    # 6. verify passes with exact rules
    rc = main(
        [
            "verify",
            "--target-root",
            str(output),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--rules-file",
            str(rules_file),
            "--exclude",
            BLOAT_PATTERNS[-1],
            "--drop-folder",
            STRAY_DMG_FOLDER_UUID,
            "--password-env",
            "ARQ_TEST_PW",
            "--json",
        ]
    )
    assert rc == 0
    verify_json = require_object(parse_json_strict(capsys.readouterr().out))
    assert verify_json["passed"] is True
    assert verify_json["orphan_files_found"] == 0

    # 7. verify fails (exit code 1) when an exclusion matches a kept file
    rc = main(
        [
            "verify",
            "--target-root",
            str(output),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--exclude",
            "family.jpg",
            "--password-env",
            "ARQ_TEST_PW",
        ]
    )
    assert rc == 1
    assert "FAILED" in capsys.readouterr().out

    # 8. Wrong password returns exit code 2
    monkeypatch.setenv("ARQ_WRONG_PW", "not-the-right-pass")
    rc = main(
        [
            "inspect",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--password-env",
            "ARQ_WRONG_PW",
        ]
    )
    assert rc == 2
    capsys.readouterr()

    # 9. --password on command line is rejected (exit code 2)
    rc = main(
        [
            "inspect",
            "--source-root",
            str(source),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--password",
            secret_pw,
        ]
    )
    assert rc == 2
    capsys.readouterr()

    # 10. generate-synthetic --unencrypted --tree-version 4 works cleanly
    unenc_dir = tmp_path / "unenc_v4"
    rc = main(
        [
            "generate-synthetic",
            "--output-root",
            str(unenc_dir),
            "--tree-version",
            "4",
            "--unencrypted",
        ]
    )
    assert rc == 0
    assert "Tree Version: 4" in capsys.readouterr().out

    # 11. rewrite with no rules or drop-folder fails with exit code 2
    rc = main(
        [
            "rewrite",
            "--source-root",
            str(unenc_dir),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
        ]
    )
    assert rc == 2
    capsys.readouterr()

    # 12. rewrite --case-insensitive --copy-mode hardlink works on unencrypted set
    hardlink_out = tmp_path / "hardlink_out"
    rc = main(
        [
            "rewrite",
            "--source-root",
            str(unenc_dir),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--exclude",
            "NODE_MODULES",
            "--case-insensitive",
            "--copy-mode",
            "hardlink",
            "--output-root",
            str(hardlink_out),
            "--apply",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    rc = main(
        [
            "verify",
            "--target-root",
            str(hardlink_out),
            "--plan-uuid",
            DEFAULT_PLAN_UUID,
            "--exclude",
            "NODE_MODULES",
            "--case-insensitive",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    # 13. Encrypted inspect without password fails on non-TTY, succeeds via getpass on TTY
    class _FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    verify_args = ["verify", "--target-root", str(output), "--plan-uuid", DEFAULT_PLAN_UUID]
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(verify_args) == 2
    assert "--password-env" in capsys.readouterr().err
    assert main([*verify_args, "--password-env", "ARQ_WRONG_PW"]) == 2
    assert "Incorrect password" in capsys.readouterr().err
    rc = main(["inspect", "--source-root", str(source), "--plan-uuid", DEFAULT_PLAN_UUID])
    assert rc == 2
    capsys.readouterr()

    monkeypatch.setattr("sys.stdin", _FakeTty())
    monkeypatch.setattr("getpass.getpass", lambda _prompt: secret_pw)
    assert main(verify_args) == 0
    rc = main(["inspect", "--source-root", str(source), "--plan-uuid", DEFAULT_PLAN_UUID])
    assert rc == 0
    tty_cap = capsys.readouterr()
    assert DEFAULT_PLAN_UUID in tty_cap.out
    assert secret_pw not in tty_cap.out
    assert secret_pw not in tty_cap.err


def test_real_arq_conventions_and_removal_report(tmp_path: Path) -> None:
    """Behaviours pinned by inspecting real Arq 7.53 data (see review notes)."""
    from arq_purge.blobs import ObjectReader
    from arq_purge.format import decode_tree
    from arq_purge.rewriter import RewriteOptions, rewrite_backup_set_detailed

    built = build_realistic_bloat_dataset(tmp_path / "src", password="pw", tree_version=4)
    rules = RuleSet.from_patterns(
        ["wt-*/", ".venv*/", "node_modules/", "/Users/mac/src/*/out/", ".cache/"]
    )
    result = rewrite_backup_set_detailed(
        tmp_path / "src",
        built.plan_uuid,
        rules,
        output_root=tmp_path / "out",
        password="pw",
        options=RewriteOptions(dry_run=False, collect_removed_paths=True),
    )
    assert result.manifest.verification is not None
    assert result.manifest.verification.source_records_compared > 0

    removed = {entry.path: entry for entry in result.removed_paths}
    assert "/Users/mac/src/myrepo/wt-1234" in removed
    assert removed["/Users/mac/src/myrepo/wt-1234"].is_dir
    assert all(entry.snapshots >= 1 for entry in result.removed_paths)
    assert not any("taxes" in path for path in removed), "dir-only rule removed a file"

    out_plan = tmp_path / "out" / built.plan_uuid
    packs = list(out_plan.rglob("*.pack"))
    assert packs
    for pack in packs:
        shard, name = pack.parent.name, pack.stem
        assert shard == shard.upper()
        assert name == name.upper()
        assert len(shard) == 2
        assert len(shard + name) == 36

    inventory = read_inventory(tmp_path / "out", built.plan_uuid, "pw")
    reader = ObjectReader(tmp_path / "out", built.plan_uuid, inventory.config, inventory.keyset)
    with closing(reader):
        names: set[str] = set()
        for folder in inventory.folders:
            for doc in folder.records.values():
                pending = [doc.node]
                while pending:
                    node = pending.pop()
                    if node.tree_blob_loc is None:
                        continue
                    assert node.tree_blob_loc.stretch_encryption_key, "must match real Arq data"
                    for name, child in decode_tree(reader.plaintext(node.tree_blob_loc)).children:
                        names.add(name)
                        pending.append(child)
    assert "wt-2023-taxes.pdf" in names


def test_cli_progress_trees_only_storage_and_unique_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source, output, report = tmp_path / "src", tmp_path / "out", tmp_path / "removed.jsonl"
    built = build_realistic_bloat_dataset(source, password=None)
    monkeypatch.setattr("arq_purge.cli.monotonic", lambda: 10.0)
    args = [
        "rewrite",
        "--source-root",
        str(source),
        "--plan-uuid",
        built.plan_uuid,
        "--exclude",
        "node_modules",
        "--progress",
    ]
    assert main([*args, "--apply", "--trees-only", "--output-root", str(output)]) == 2
    assert "--trees-only" in capsys.readouterr().err
    assert not output.exists()
    assert main([*args, "--dry-run", "--trees-only", "--removed-report", str(report)]) == 0
    captured = capsys.readouterr()
    assert "Storage: " in captured.out
    assert "(frees " in captured.out
    assert "Removal roots across all snapshots: 0 files, 3 dirs" in captured.out
    assert "Removal roots report: 1 entries" in captured.out
    assert len(report.read_text().splitlines()) == 1
    assert "not verified" in captured.err
    assert captured.err.count("records ") == 1
    assert "node_modules" not in captured.err
    assert not output.exists()
    assert main([*args, "--apply", "--group-readable", "--output-root", str(output)]) == 0
    captured = capsys.readouterr()
    assert len(captured.err.splitlines()) == 1
    assert "node_modules" not in captured.err
    assert output.stat().st_mode & 0o777 == 0o750
    assert (
        main(
            [
                "verify",
                "--target-root",
                str(output),
                "--plan-uuid",
                built.plan_uuid,
                "--source-root",
                str(source),
                "--exclude",
                "node_modules",
                "--progress",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert len(captured.err.splitlines()) == 1
    assert "verify: records " in captured.err
    assert "node_modules" not in captured.err


def test_check_fresh_managed_live_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    import shutil

    snap, live = tmp_path / "snap", tmp_path / "live"
    build_realistic_bloat_dataset(snap, password=None)
    shutil.copytree(snap, live)
    replacement = tmp_path / "replacement"
    rewrite_backup_set(
        snap,
        DEFAULT_PLAN_UUID,
        RuleSet.from_patterns(["node_modules/"]),
        output_root=replacement,
        options=RewriteOptions(dry_run=False),
    )
    monkeypatch.setattr(storage, "_MANAGED", (live,))
    args = [
        "check-fresh",
        "--source-root",
        str(snap),
        "--live-root",
        str(live),
        "--new-root",
        str(replacement),
        "--exclude",
        "node_modules/",
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
    ]
    assert main(args) == 0
    success = capsys.readouterr().out
    assert all(str(root) in success for root in (snap, live, replacement))
    assert main([*args, "--live-root", str(snap)]) != 0
    assert main([*args, "--new-root", str(snap)]) != 0
    assert main([*args, "--exclude", "Documents"]) != 0
    extra = tmp_path / "protect.txt"
    extra.write_text("node_modules/\n")
    assert main([*args, "--protect-file", str(extra)]) != 0
    # A different but internally valid replacement is not proof of SNAP equivalence.
    stale = tmp_path / "stale"
    earlier = tmp_path / "earlier"
    shutil.copytree(snap, earlier)
    next(earlier.rglob("*.backuprecord")).unlink()
    rewrite_backup_set(
        earlier,
        DEFAULT_PLAN_UUID,
        RuleSet.from_patterns(["node_modules/"]),
        output_root=stale,
        # Keep target-only strict verification independent of the stale source.
        options=RewriteOptions(dry_run=False, pack_config=PackConfig(max_unused_percent=0)),
    )
    assert verify_backup_set(stale, DEFAULT_PLAN_UUID, strict_storage=True).passed
    storage.check_distinct_roots_and_live_inventory(snap, live, stale, DEFAULT_PLAN_UUID)
    with pytest.raises(ArqVerificationError, match="Snapshot set differs"):
        check_fresh(snap, live, stale, DEFAULT_PLAN_UUID, RuleSet.from_patterns(["node_modules/"]))
    assert main([*args, "--new-root", str(stale)]) != 0
    assert "Snapshot set differs" in capsys.readouterr().err
    orphan = replacement / DEFAULT_PLAN_UUID / "standardobjects/extra"
    orphan.parent.mkdir(exist_ok=True)
    orphan.write_bytes(b"orphan")
    assert main(args) != 0
    orphan.unlink()
    plan = live / DEFAULT_PLAN_UUID
    record = next(plan.rglob("*.backuprecord"))
    new = record.with_name("new.backuprecord")
    new.write_bytes(record.read_bytes())
    assert main(args) != 0
    new.unlink()
    for path in (record, plan / "backupconfig.json"):
        info = path.stat()
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
        assert main(args) != 0
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        assert main(args) == 0


def test_verify_combined_json_single_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source, target = tmp_path / "source", tmp_path / "target"
    built = build_realistic_bloat_dataset(source, password="pw")
    rewrite_backup_set(
        source,
        built.plan_uuid,
        RuleSet.from_patterns(["node_modules/"]),
        output_root=target,
        password="pw",
        options=RewriteOptions(dry_run=False),
    )
    args = [
        "verify",
        "--source-root",
        str(source),
        "--target-root",
        str(target),
        "--plan-uuid",
        built.plan_uuid,
        "--password-stdin",
        "--json",
    ]
    for passed in (True, False):
        monkeypatch.setattr("sys.stdin", io.StringIO("pw\n"))
        rc = main([*args, "--exclude", "node_modules/"] if passed else args)
        result = require_object(parse_json_strict(capsys.readouterr().out))
        assert result["passed"] is passed
        assert rc == (0 if passed else 1)
        if passed:
            assert result["source_records_compared"] == sum(map(len, built.record_paths.values()))
        else:
            assert "Source equivalence failed" in str(result["errors"])
    terminal = io.StringIO("pw\n")
    monkeypatch.setattr(terminal, "isatty", lambda: True)
    monkeypatch.setattr("sys.stdin", terminal)
    assert main(args) == 2
    assert terminal.tell() == 0


def test_removal_report_preflight_and_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source, out, report = tmp_path / "src", tmp_path / "out", tmp_path / "report"
    built = build_realistic_bloat_dataset(source, password=None)
    args = [
        "rewrite",
        "--source-root",
        str(source),
        "--plan-uuid",
        built.plan_uuid,
        "--output-root",
        str(out),
        "--apply",
        "--exclude",
        "node_modules/",
        "--removed-report",
        str(report),
        "--removed-report-descendants",
    ]
    assert main([*args, "--manifest-out", str(report)]) == 2
    assert main([*args, "--no-verify"]) == 2
    assert not out.exists()

    def validate(path: Path, src: Path, output: Path | None) -> None:
        if out.exists():
            report.write_bytes(b"existing")
        storage.validate_manifest_path(path, src, output)

    monkeypatch.setattr("arq_purge.cli.validate_manifest_path", validate)
    assert main(args) == 1
    assert "already published" in capsys.readouterr().err
    assert report.read_bytes() == b"existing"
    assert out.exists()


def _home_tree(paths: tuple[str, ...]) -> SyntheticDirSpec:
    children: list[tuple[str, SyntheticDirSpec | SyntheticFileSpec]] = []
    for name in sorted({path.split("/", 1)[0] for path in paths}):
        below = tuple(path.split("/", 1)[1] for path in paths if path.startswith(name + "/"))
        children.append((name, _home_tree(below) if below else SyntheticFileSpec(name.encode())))
    return SyntheticDirSpec(tuple(children))


def test_shipped_rules_protect_home_history(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = Path(__file__).resolve().parents[1]
    directory = project / "rules"
    protected = directory / "protected-paths.txt"
    assert protected.read_bytes() == (project / "arq_purge/protected-paths.txt").read_bytes()
    keep = (
        ".cache/old-history-20261212/all-local-branches.bundle",
        ".local/share/opencode/opencode.db",
        "Library/Application Support/Cursor/User/workspaceStorage/x/state.vscdb",
        "Library/Application Support/Firefox/Profiles/x/places.sqlite",
        "Library/Application Support/BraveSoftware/Brave-Browser/Default/History",
        "Library/Application Support/TorBrowser-Data/Browser/x/places.sqlite",
        ".claude/projects/x.jsonl",
        "Pictures/sparsebundles/Target.sparsebundle/bands/0",
        "Documents/project/DerivedData/research.sqlite",
        "src/p/build-scripts/release.sh",
    )
    root = _home_tree((*keep, "Documents/x/node_modules/a.js", ".cache/uv/stale"))
    folder = SyntheticFolderSpec(
        "home", "/Users/mac", "home", (SyntheticSnapshotSpec(SNAPSHOT_2022_TS, root),)
    )
    source, output = tmp_path / "source", tmp_path / "output"
    build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    common = [
        "--source-root",
        str(source),
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
        "--rules-file",
        str(directory / "purge-rules.txt"),
    ]
    report = tmp_path / "roots"
    rewrite = [
        "rewrite",
        *common,
        "--output-root",
        str(output),
        "--apply",
        "--removed-report",
        str(report),
        "--json",
    ]
    assert main(rewrite) == 2
    message = capsys.readouterr().err
    removal = "/Users/mac/Documents/x/node_modules"
    assert all(
        s in message for s in ("node_modules/", removal, "protected path '/Users/mac/Documents'")
    )
    assert not output.exists()
    assert not report.exists()
    allow = ["--allow-protected-removal", removal]
    assert main([*rewrite, *allow]) == 0
    manifest = PurgeManifest.from_json_str(capsys.readouterr().out)
    assert manifest.allow_protected_removal == manifest.allowed_removal_roots == (removal,)
    entries = [require_object(parse_json_strict(line)) for line in report.read_text().splitlines()]
    assert {e["path"]: e["allowed_by"] for e in entries if isinstance(e["path"], str)} == {
        removal: removal,
        "/Users/mac/.cache/uv": None,
    }
    files = _extract_snapshot_files(output, DEFAULT_PLAN_UUID, "home", None)[SNAPSHOT_2022_TS]
    assert {path: value[1] for path, value in files.items()} == {
        "/Users/mac/" + name: name.split("/")[-1].encode() for name in keep
    }
    verify = ["verify", *common, "--target-root", str(output), "--strict-storage"]
    assert main(verify) == 1
    assert main([*verify, *allow]) == 0
    assert main([*verify, "--no-default-protect"]) == 0
    custom = tmp_path / "custom"
    custom.write_text("stale\n")
    assert (
        main([*verify, *allow, "--protect-file", str(protected), "--protect-file", str(custom)])
        == 1
    )


def test_rewrite_reports_every_protection_conflict_in_one_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rules_dir = Path(__file__).resolve().parents[1] / "rules"
    conflicted = (
        "Documents/x/node_modules/a.js",
        ".copilot/session-state/s1/files/check/node_modules/b.js",
        ".claude/projects/p/node_modules/c.js",
    )
    root = _home_tree((*conflicted, "src/repo/node_modules/d.js", "Documents/keep.txt"))
    folder = SyntheticFolderSpec(
        "home", "/Users/mac", "home", (SyntheticSnapshotSpec(SNAPSHOT_2022_TS, root),)
    )
    source, output = tmp_path / "source", tmp_path / "output"
    build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    conflicts = tmp_path / "conflicts.jsonl"
    base = [
        "rewrite",
        "--source-root",
        str(source),
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
        "--rules-file",
        str(rules_dir / "purge-rules.txt"),
        "--conflicts-report",
        str(conflicts),
    ]
    for extra in ([], ["--apply", "--output-root", str(output)]):
        conflicts.unlink(missing_ok=True)
        assert main([*base, *extra]) == 2
        err = capsys.readouterr().err
        assert "3 protection conflict(s)" in err
        assert not output.exists()
        entries = [require_object(parse_json_strict(x)) for x in conflicts.read_text().splitlines()]
        assert sorted(str(e["authorize"]) for e in entries) == sorted(
            "/Users/mac/" + path.rsplit("/", 1)[0] for path in conflicted
        )
        assert {str(e["protected_path"]) for e in entries} == {
            "/Users/mac/Documents",
            "/Users/mac/.copilot",
            "/Users/mac/.claude/projects",
        }
    allow = [
        x
        for path in conflicted
        for x in ("--allow-protected-removal", "/Users/mac/" + path.rsplit("/", 1)[0])
    ]
    conflicts.unlink()
    assert main([*base, *allow]) == 0
    assert not conflicts.exists()


@pytest.mark.parametrize(
    ("base", "relative", "extra"),
    [
        ("/Users/mac", ".cache/old-history-1/project/node_modules/private.js", []),
        ("/Users/mac", ".cache/old-history-1/recovery.bundle", ["--exclude", ".cache/"]),
        ("/Users/mac/.cache/old-history-1", "recovery.bundle", ["--drop-folder", "home"]),
        ("/", "Users/mac/Documents/project/node_modules/private.js", []),
        ("/Users", "mac/Documents/project/node_modules/private.js", []),
        ("/Users/mac/Documents", "project/node_modules/private.js", []),
        ("/Users/mac/Documents/subdir", "project/node_modules/private.js", []),
    ],
)
def test_shipped_policy_rejects_unsafe_replacement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], base: str, relative: str, extra: list[str]
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    root = _home_tree((relative,))
    folder = SyntheticFolderSpec(
        "home", base, "home", (SyntheticSnapshotSpec(SNAPSHOT_2022_TS, root),)
    )
    build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    core = Path(__file__).resolve().parents[1] / "rules/purge-rules.txt"
    args = [
        "--source-root",
        str(source),
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
        "--rules-file",
        str(core),
        *extra,
    ]
    apply = ["rewrite", *args, "--output-root", str(output), "--apply"]
    assert main(apply) == 2
    assert "protected path" in capsys.readouterr().err
    assert not output.exists()
    assert main([*apply, "--no-default-protect"]) == 0
    assert main(["verify", *args, "--target-root", str(output), "--strict-storage"]) == 1
    assert "protected path" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [
        ("--protect-file", "\ufeff/Users/*/Documents", "BOM"),
        ("--protect-file", "# comment\ufeff\nprotected", "BOM"),
        ("--protect-file", "", "no active patterns"),
        ("--protect-file", "# comments\n  \n", "no active patterns"),
        ("--rules-file", "\ufeffcache", "BOM"),
        ("--rules-file", "ca\ufeffche", "BOM"),
        ("--allow-protected-removal", "/ca\ufeffche", "BOM"),
        ("--allow-protected-removal", "cache", "absolute"),
        ("--allow-protected-removal", "/Users/*/cache", "wildcard-free"),
        ("--allow-protected-removal-pattern", "\ufeffcache", "BOM"),
    ],
)
def test_cli_rejects_unsafe_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str, value: str, message: str
) -> None:
    if option.endswith("-file"):
        policy = tmp_path / "policy"
        policy.write_text(value)
        value = str(policy)
    args = [
        "rewrite",
        "--source-root",
        str(tmp_path),
        "--plan-uuid",
        "plan",
        "--exclude",
        "cache",
        option,
        value,
    ]
    for flags in ([], ["--no-default-protect"]):
        assert main([*args, *flags]) == 2
        assert message in capsys.readouterr().err


def test_cli_rejects_empty_default_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("arq_purge.cli.__file__", str(tmp_path / "cli.py"))
    (tmp_path / "protected-paths.txt").write_text("# no active patterns\n")
    assert main(["verify", "--target-root", str(tmp_path), "--plan-uuid", "plan"]) == 2
    assert "no active patterns" in capsys.readouterr().err


def test_nested_protection_and_override_reporting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    root = _home_tree(("Documents/proj/node_modules/Target.sparsebundle/bands/0",))
    folder = SyntheticFolderSpec(
        "home", "/Users/mac", "home", (SyntheticSnapshotSpec(SNAPSHOT_2022_TS, root),)
    )
    build_synthetic_backup(source, SyntheticBackupSpec((folder,), is_encrypted=False))
    removal = "/Users/mac/Documents/proj/node_modules"
    nested = removal + "/Target.sparsebundle"
    args = [
        "--source-root",
        str(source),
        "--plan-uuid",
        DEFAULT_PLAN_UUID,
        "--exclude",
        "node_modules/",
    ]
    apply = ["rewrite", *args, "--output-root", str(output), "--apply"]
    allow = ["--allow-protected-removal", removal]
    assert main([*apply, *allow]) == 2
    assert nested in capsys.readouterr().err
    assert not output.exists()
    assert main([*apply, "--allow-protected-removal", nested]) == 2
    assert not output.exists()
    report, manifest = tmp_path / "roots.jsonl", tmp_path / "manifest.json"
    both = [*allow, "--allow-protected-removal", nested]
    assert (
        main(
            [
                "rewrite",
                *args,
                *both,
                "--dry-run",
                "--manifest-out",
                str(manifest),
                "--removed-report",
                str(report),
                "--removed-report-descendants",
            ]
        )
        == 0
    )
    summary = capsys.readouterr().out
    assert all(
        text in summary
        for text in (
            "WARNING",
            "Authorized protected removals: 2",
            "Bypassed protected paths: 2",
            repr(removal),
            repr(nested),
            repr("/Users/mac/Documents"),
        )
    )
    audit = PurgeManifest.from_json_str(manifest.read_text())
    assert audit.allowed_removal_roots == (removal, nested)
    assert audit.bypassed_protected_paths == ("/Users/mac/Documents", nested)
    entries = [require_object(parse_json_strict(line)) for line in report.read_text().splitlines()]
    assert next(e for e in entries if e["path"] == removal)["bypassed_protected_paths"] == list(
        audit.bypassed_protected_paths
    )
    assert next(e for e in entries if e["path"] == nested)["allowed_by"] == nested
    assert main([*apply, "--allow-protected-removal-pattern", "/Users/*/Documents/**"]) == 0
    assert "WARNING: broad" in capsys.readouterr().err
    verify = ["verify", *args, "--target-root", str(output)]
    assert main([*verify, *allow]) == 1
    assert main([*verify, *both]) == 0
