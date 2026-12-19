"""Unit tests for exclusion rules, logical paths, and purge manifest reporting."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arq_purge import __version__, storage
from arq_purge.errors import ArqFormatError, ArqRuleError, ArqSafetyError
from arq_purge.format import parse_json_strict, require_object
from arq_purge.report import (
    FolderRewriteReport,
    PackMigrationReport,
    PurgeManifest,
    RuleHitStat,
    VerificationReport,
)
from arq_purge.rules import CompiledRule, LogicalPath, RuleSet, parse_posix_parts


def test_parse_posix_parts_valid() -> None:
    assert parse_posix_parts("/") == ()
    assert parse_posix_parts("/Users") == ("Users",)
    assert parse_posix_parts("/Users/mac") == ("Users", "mac")
    assert parse_posix_parts("mac/src/proj/out") == ("mac", "src", "proj", "out")
    assert parse_posix_parts("Library/Group Containers/HUAQ24HBR6.dev.orbstack") == (
        "Library",
        "Group Containers",
        "HUAQ24HBR6.dev.orbstack",
    )
    assert parse_posix_parts("/Users/mac", require_absolute=True) == ("Users", "mac")


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "//",
        "//Users",
        "/Users//mac",
        "/Users/mac/",
        "Users/mac/",
        ".",
        "..",
        "./foo",
        "../foo",
        "/Users/./mac",
        "/Users/../etc",
        "a/b/..",
        "foo\\bar",
        "/Users\\mac",
        "foo\x00bar",
        "/Users/m\x00ac",
    ],
)
def test_parse_posix_parts_rejects_invalid(bad_path: str) -> None:
    with pytest.raises(ArqRuleError):
        parse_posix_parts(bad_path)


def test_parse_posix_parts_require_absolute() -> None:
    with pytest.raises(ArqRuleError):
        parse_posix_parts("Users/mac", require_absolute=True)


def test_logical_path_joining_across_folder_roots() -> None:
    ruleset = RuleSet.from_patterns(["/Users/mac/src/*/out"])

    cases = [
        ("/", ("Users", "mac", "src", "proj", "out")),
        ("/Users", ("mac", "src", "proj", "out")),
        ("/Users/mac", ("src", "proj", "out")),
    ]
    expected_abs = ("Users", "mac", "src", "proj", "out")

    for local_path, rel_parts in cases:
        logical = LogicalPath.from_local_path(local_path, rel_parts)
        assert logical.absolute == expected_abs
        assert logical.absolute.count("Users") == 1
        matched = ruleset.match(logical.absolute, logical.relative)
        assert matched is not None
        assert matched.raw_pattern == "/Users/mac/src/*/out"
        assert matched.kind == "absolute"


def test_logical_path_child() -> None:
    root = LogicalPath.from_local_path("/Users/mac")
    child = root.child("src").child("proj").child("out")
    assert child.folder_base == ("Users", "mac")
    assert child.relative == ("src", "proj", "out")
    assert child.absolute == ("Users", "mac", "src", "proj", "out")

    for bad_name in ("", ".", "..", "a/b", "a\x00b"):
        with pytest.raises(ArqRuleError):
            root.child(bad_name)


def test_rule_kind_classification() -> None:
    ruleset = RuleSet.from_patterns(
        [
            "node_modules",
            ".venv*",
            "wt-*",
            "Library/Messages/Caches",
            "Library/Group Containers/HUAQ24HBR6.dev.orbstack",
            "/Users/mac/src/*/out",
            "/Applications",
            "**/cache",
            "/Users/**/build-*",
            "src/**/out",
        ]
    )
    kinds = {rule.raw_pattern: rule.kind for rule in ruleset.rules}
    assert kinds == {
        "node_modules": "basename",
        ".venv*": "basename",
        "wt-*": "basename",
        "Library/Messages/Caches": "relative_suffix",
        "Library/Group Containers/HUAQ24HBR6.dev.orbstack": "relative_suffix",
        "/Users/mac/src/*/out": "absolute",
        "/Applications": "absolute",
        "**/cache": "recursive",
        "/Users/**/build-*": "recursive",
        "src/**/out": "recursive",
    }


def test_basename_and_wildcard_basename_rules() -> None:
    ruleset = RuleSet.from_patterns(["node_modules", ".venv*", "wt-*", "tmp-?.log"])

    for abs_path, expected in [
        ("/node_modules", "node_modules"),
        ("/Users/mac/work/app/node_modules", "node_modules"),
        ("/Users/mac/work/app/.venv", ".venv*"),
        ("/Users/mac/work/app/.venv-311", ".venv*"),
        ("/Users/mac/work/wt-feature", "wt-*"),
        ("/Users/mac/tmp-a.log", "tmp-?.log"),
    ]:
        parts = parse_posix_parts(abs_path)
        hit = ruleset.match(parts, parts)
        assert hit is not None
        assert hit.raw_pattern == expected

    for non_match in [
        "/Users/mac/work/node_modules_backup",
        "/Users/mac/work/venv",
        "/Users/mac/work/my-wt-feature",
        "/Users/mac/tmp-ab.log",
    ]:
        parts = parse_posix_parts(non_match)
        assert ruleset.match(parts, parts) is None

    assert ruleset.match((), ()) is None


def test_relative_suffix_rules() -> None:
    ruleset = RuleSet.from_patterns(
        [
            "Library/Messages/Caches",
            "Library/Group Containers/HUAQ24HBR6.dev.orbstack",
        ]
    )

    # Under /Users root
    p1 = LogicalPath.from_local_path("/Users", ("mac", "Library", "Messages", "Caches"))
    hit1 = ruleset.match(p1.absolute, p1.relative)
    assert hit1 is not None
    assert hit1.raw_pattern == "Library/Messages/Caches"

    # Folder rooted inside Library itself: rel_parts is shorter than rule, abs_parts matches suffix
    p2 = LogicalPath.from_local_path("/Users/mac/Library", ("Messages", "Caches"))
    hit2 = ruleset.match(p2.absolute, p2.relative)
    assert hit2 is not None
    assert hit2.raw_pattern == "Library/Messages/Caches"

    # Spaces in path components
    p3 = LogicalPath.from_local_path(
        "/Users/mac", ("Library", "Group Containers", "HUAQ24HBR6.dev.orbstack")
    )
    hit3 = ruleset.match(p3.absolute, p3.relative)
    assert hit3 is not None
    assert hit3.raw_pattern == "Library/Group Containers/HUAQ24HBR6.dev.orbstack"

    # Direct match does not match descendant (use match_or_ancestor for descendants)
    p4 = p1.child("db.sqlite")
    assert ruleset.match(p4.absolute, p4.relative) is None

    # Wrong intermediate component does not match
    p5 = LogicalPath.from_local_path("/Users/mac", ("Library", "Other", "Messages", "Caches"))
    assert ruleset.match(p5.absolute, p5.relative) is None


def test_star_and_question_never_cross_slash() -> None:
    ruleset = RuleSet.from_patterns(
        [
            "/Users/mac/src/*/out",
            "work/*/dist",
            "a?b/file",
        ]
    )

    # Exact single component matches
    m1 = parse_posix_parts("/Users/mac/src/proj/out")
    assert ruleset.match(m1, m1) is not None

    # Multi-component intermediate path must NOT match '*'
    nm1 = parse_posix_parts("/Users/mac/src/nested/proj/out")
    assert ruleset.match(nm1, nm1) is None

    # Zero components must NOT match '*'
    nm2 = parse_posix_parts("/Users/mac/src/out")
    assert ruleset.match(nm2, nm2) is None

    # Relative suffix '*' also does not cross '/'
    m2 = parse_posix_parts("/Users/mac/work/app/dist")
    assert ruleset.match(m2, m2) is not None
    nm3 = parse_posix_parts("/Users/mac/work/a/b/dist")
    assert ruleset.match(nm3, nm3) is None

    # '?' does not cross '/'
    m3 = parse_posix_parts("/Users/mac/axb/file")
    assert ruleset.match(m3, m3) is not None
    nm4 = parse_posix_parts("/Users/mac/a/b/file")
    assert ruleset.match(nm4, nm4) is None


def test_recursive_rules() -> None:
    ruleset = RuleSet.from_patterns(
        [
            "**/cache",
            "/Users/**/build-*",
            "src/**/target",
        ]
    )

    # **/cache matches zero and multiple leading components
    for path_str in ["/cache", "/Users/cache", "/Users/mac/a/b/c/cache"]:
        parts = parse_posix_parts(path_str)
        hit = ruleset.match(parts, parts)
        assert hit is not None
        assert hit.raw_pattern == "**/cache"

    # /Users/**/build-* is root-anchored and matches zero or more middle components
    for path_str in [
        "/Users/build-debug",
        "/Users/mac/build-release",
        "/Users/mac/src/proj/sub/build-arm64",
    ]:
        parts = parse_posix_parts(path_str)
        hit = ruleset.match(parts, parts)
        assert hit is not None
        assert hit.raw_pattern == "/Users/**/build-*"

    # Anchored recursive rule must NOT match if root prefix differs
    non_anchored = parse_posix_parts("/opt/Users/mac/build-debug")
    assert ruleset.match(non_anchored, non_anchored) is None

    # Unanchored recursive rule without leading '**' matches at any depth
    for path_str in ["/src/target", "/src/a/b/target", "/Users/mac/src/proj/target"]:
        parts = parse_posix_parts(path_str)
        hit = ruleset.match(parts, parts)
        assert hit is not None
        assert hit.raw_pattern == "src/**/target"

    # Does not match descendants directly without match_or_ancestor
    deep = parse_posix_parts("/Users/mac/src/proj/build-arm64/artifact.o")
    assert ruleset.match(deep, deep) is None


def test_match_or_ancestor_for_descendants() -> None:
    ruleset = RuleSet.from_patterns(
        [
            "node_modules",
            "Library/Messages/Caches",
            "/Users/mac/OrbStack",
            "/Users/**/build-*",
        ]
    )

    cases = [
        (
            "/Users/mac",
            ("OrbStack", "vms", "ubuntu", "disk.img"),
            "/Users/mac/OrbStack",
        ),
        (
            "/Users",
            ("mac", "Library", "Messages", "Caches", "sub", "item.db"),
            "Library/Messages/Caches",
        ),
        (
            "/Users/mac",
            ("work", "app", "node_modules", "lodash", "index.js"),
            "node_modules",
        ),
        (
            "/Users/mac",
            ("src", "proj", "build-release", "obj", "main.o"),
            "/Users/**/build-*",
        ),
    ]
    for local_path, rel_parts, expected_pattern in cases:
        logical = LogicalPath.from_local_path(local_path, rel_parts)
        assert ruleset.match(logical.absolute, logical.relative) is None
        hit = ruleset.match_or_ancestor(logical.absolute, logical.relative)
        assert hit is not None
        assert hit.raw_pattern == expected_pattern

    # Also works when error paths provide only abs_parts (rel_parts = ())
    err_abs = parse_posix_parts("/Users/mac/OrbStack/docker/layers/123")
    hit_err = ruleset.match_or_ancestor(err_abs, ())
    assert hit_err is not None
    assert hit_err.raw_pattern == "/Users/mac/OrbStack"

    # Non-excluded deep path returns None
    safe = LogicalPath.from_local_path("/Users/mac", ("Documents", "notes", "todo.md"))
    assert ruleset.match_or_ancestor(safe.absolute, safe.relative) is None

    # Shallowest matching ancestor wins (matching top-down directory pruning)
    nested = LogicalPath.from_local_path(
        "/Users/mac", ("OrbStack", "project", "node_modules", "pkg")
    )
    hit_nested = ruleset.match_or_ancestor(nested.absolute, nested.relative)
    assert hit_nested is not None
    assert hit_nested.raw_pattern == "/Users/mac/OrbStack"


def test_matches_root_fail_closed() -> None:
    root_mac = parse_posix_parts("/Users/mac")

    assert RuleSet.from_patterns(["/Users/mac"]).matches_root(root_mac) is not None
    assert RuleSet.from_patterns(["/Users"]).matches_root(root_mac) is not None
    assert RuleSet.from_patterns(["mac"]).matches_root(root_mac) is not None
    assert RuleSet.from_patterns(["/Users/*"]).matches_root(root_mac) is not None
    assert RuleSet.from_patterns(["**"]).matches_root(()) is not None

    safe_rules = RuleSet.from_patterns(
        ["node_modules", "/Users/mac/src/*/out", "Library/Messages/Caches"]
    )
    assert safe_rules.matches_root(root_mac) is None
    assert safe_rules.matches_root(()) is None


def test_case_sensitive_vs_case_insensitive() -> None:
    patterns = [
        "DerivedData",
        "Library/Messages/Caches",
        "/Users/mac/OrbStack",
        "/Users/**/Build-*",
    ]
    sensitive = RuleSet.from_patterns(patterns, case_sensitive=True)
    insensitive = RuleSet.from_patterns(patterns, case_sensitive=False)

    variant_paths = [
        "/Users/mac/work/deriveddata",
        "/Users/mac/library/messages/caches",
        "/users/MAC/orbstack",
        "/users/mac/src/proj/build-debug",
    ]
    for path_str in variant_paths:
        parts = parse_posix_parts(path_str)
        assert sensitive.match(parts, parts) is None
        assert insensitive.match(parts, parts) is not None

    assert sensitive.fingerprint != insensitive.fingerprint


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "   ",
        "/",
        "//Users",
        "/Users//mac",
        "node_modules//",
        ".",
        "..",
        "./cache",
        "../cache",
        "/Users/./mac",
        "/Users/../etc",
        "Library/../Caches",
        "!node_modules",
        "!/Users/mac/keep",
        "foo\x00bar",
        "/Users/m\x00ac",
        "foo\\bar",
        "/Users\\mac",
        "foo\nbar",
        "foo\rbar",
    ],
)
def test_invalid_rules_rejected(bad_pattern: str) -> None:
    with pytest.raises(ArqRuleError):
        RuleSet.from_patterns([bad_pattern])


def test_drop_folder_uuids_and_fingerprint_determinism() -> None:
    r1 = RuleSet.from_patterns(
        ["node_modules", "/Users/mac/OrbStack"],
        drop_folder_uuids=["folder-b", "folder-a"],
    )
    r2 = RuleSet.from_patterns(
        ["node_modules", "/Users/mac/OrbStack"],
        drop_folder_uuids=["folder-a", "folder-b"],
    )
    r3 = RuleSet.from_patterns(
        ["/Users/mac/OrbStack", "node_modules"],
        drop_folder_uuids=["folder-a", "folder-b"],
    )
    r4 = RuleSet.from_patterns(
        ["node_modules", "/Users/mac/OrbStack"],
        drop_folder_uuids=["folder-a"],
    )

    assert len(r1.fingerprint) == 64
    assert r1.fingerprint == r2.fingerprint
    assert r1.fingerprint != r3.fingerprint
    assert r1.fingerprint != r4.fingerprint

    assert r1.should_drop_folder("folder-a") is True
    assert r1.should_drop_folder("folder-b") is True
    assert r1.should_drop_folder("folder-c") is False

    # Direct construction computes matching fingerprint and rejects tampered one
    direct = RuleSet(rules=r1.rules, drop_folder_uuids=r1.drop_folder_uuids)
    assert direct.fingerprint == r1.fingerprint
    with pytest.raises(ArqRuleError):
        RuleSet(rules=r1.rules, drop_folder_uuids=r1.drop_folder_uuids, fingerprint="0" * 64)

    for bad_uuid in ("", "a/b", "a\\b", "a\x00b"):
        with pytest.raises(ArqRuleError):
            RuleSet.from_patterns([], drop_folder_uuids=[bad_uuid])


def test_ruleset_from_file(tmp_path: Path) -> None:
    rules_file = tmp_path / "exclude-rules.txt"
    rules_file.write_text(
        "\n".join(
            [
                "# Top-level comment",
                "",
                "   # Indented comment",
                "   ",
                "node_modules",
                ".venv*",
                "Library/Group Containers/HUAQ24HBR6.dev.orbstack",
                "/Users/mac/src/*/out",
                "**/cache",
            ]
        )
        + "\r\n",
        encoding="utf-8",
    )

    ruleset = RuleSet.from_file(
        rules_file,
        drop_folder_uuids=["DROP-FOLDER-1"],
        case_sensitive=False,
    )
    assert [rule.raw_pattern for rule in ruleset.rules] == [
        "node_modules",
        ".venv*",
        "Library/Group Containers/HUAQ24HBR6.dev.orbstack",
        "/Users/mac/src/*/out",
        "**/cache",
    ]
    assert ruleset.case_sensitive is False
    assert ruleset.should_drop_folder("DROP-FOLDER-1") is True

    # Invalid UTF-8 rejected cleanly
    bad_file = tmp_path / "bad-utf8.txt"
    bad_file.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ArqRuleError):
        RuleSet.from_file(bad_file)


def test_compiled_rule_is_anchored() -> None:
    anchored = CompiledRule(raw_pattern="/Users/mac", kind="absolute", components=("Users", "mac"))
    unanchored = CompiledRule(raw_pattern="**/cache", kind="recursive", components=("**", "cache"))
    assert anchored.is_anchored is True
    assert unanchored.is_anchored is False


def test_purge_manifest_json_round_trip() -> None:
    pack_report = PackMigrationReport(
        source_pack_files_referenced=12,
        output_blob_packs=3,
        output_large_blob_packs=1,
        output_tree_packs=1,
        migrated_packed_blobs=420,
        migrated_packed_bytes=52_428_800,
        migrated_unpacked_blobs=4,
        migrated_unpacked_bytes=8_192,
        output_trees_written=55,
        output_tree_bytes=131_072,
        tree_rewrite_cache_hits=300,
        tree_dedup_hits=15,
    )
    folders = (
        FolderRewriteReport(
            folder_uuid="48E73ACC-31AB-40FF-9789-29FB56E24468",
            local_path="/Users/mac",
            dropped=False,
            records_discovered=20,
            records_rewritten=20,
            records_incomplete=1,
            files_removed=1500,
            dirs_removed=120,
            deleted_nodes_removed=12,
            errors_removed=5,
            logical_bytes_before=10_000_000_000,
            logical_bytes_after=6_500_000_000,
        ),
        FolderRewriteReport(
            folder_uuid="99999999-31AB-40FF-9789-29FB56E24468",
            local_path="/Applications",
            dropped=True,
            records_discovered=5,
            records_rewritten=0,
            records_incomplete=0,
            files_removed=0,
            dirs_removed=0,
            deleted_nodes_removed=0,
            errors_removed=0,
            logical_bytes_before=0,
            logical_bytes_after=0,
        ),
    )
    hits = (
        RuleHitStat(
            pattern="node_modules",
            removed_entries=1200,
            removed_logical_bytes=2_500_000_000,
        ),
        RuleHitStat(
            pattern="/Users/mac/src/*/out",
            removed_entries=300,
            removed_logical_bytes=1_000_000_000,
        ),
    )
    verification = VerificationReport(
        passed=True,
        records_checked=20,
        trees_checked=55,
        blobs_checked=424,
        pack_files_checked=5,
        unpacked_files_checked=4,
        excluded_paths_found=0,
        orphan_files_found=0,
        errors=(),
    )

    apply_manifest = PurgeManifest(
        tool_version=__version__,
        mode="apply",
        plan_uuid="24FE25CA-063E-41A2-816A-B190CF570421",
        config_fingerprint="a" * 64,
        ruleset_fingerprint="b" * 64,
        folders=folders,
        pack_migration=pack_report,
        rule_hits=hits,
        verification=verification,
        warnings=("1 incomplete record retained",),
    )

    json_str = apply_manifest.to_json_str()
    parsed = require_object(parse_json_strict(json_str))
    assert parsed == apply_manifest.to_json_object()
    assert json_str == json.dumps(parsed, indent=2, sort_keys=True)
    assert PurgeManifest.from_json_str(json_str) == apply_manifest

    # Dry-run manifest with verification=None
    dry_run_manifest = PurgeManifest(
        tool_version=__version__,
        mode="dry_run",
        plan_uuid="24FE25CA-063E-41A2-816A-B190CF570421",
        config_fingerprint="a" * 64,
        ruleset_fingerprint="b" * 64,
        folders=folders,
        pack_migration=pack_report,
        rule_hits=hits,
        verification=None,
        warnings=(),
    )
    dry_json_str = dry_run_manifest.to_json_str()
    assert require_object(parse_json_strict(dry_json_str))["verification"] is None
    assert PurgeManifest.from_json_str(dry_json_str) == dry_run_manifest

    # Reject invalid mode and missing fields
    bad_mode = apply_manifest.to_json_object()
    bad_mode["mode"] = "invalid_mode"
    with pytest.raises(ArqFormatError):
        PurgeManifest.from_json_object(bad_mode)

    missing_field = apply_manifest.to_json_object()
    del missing_field["plan_uuid"]
    with pytest.raises(ArqFormatError):
        PurgeManifest.from_json_object(missing_field)


def test_rules_file_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    managed = tmp_path / "managed"
    managed.mkdir()
    monkeypatch.setattr(storage, "_MANAGED", (managed,))
    rules = managed / "rules"
    rules.write_bytes(b"cache")
    alias = tmp_path / "alias"
    alias.symlink_to(rules)
    for path in (rules, alias):
        with pytest.raises(ArqSafetyError):
            RuleSet.from_file(path)
    large = tmp_path / "large"
    large.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    with pytest.raises(ArqRuleError, match="4 MiB"):
        RuleSet.from_file(large)


def test_duplicate_rules_preserve_first_match() -> None:
    patterns = ["Cache", "cache", "other", "Cache"]
    assert [r.raw_pattern for r in RuleSet.from_patterns(patterns).rules] == patterns[:3]
    insensitive = RuleSet.from_patterns(patterns, case_sensitive=False)
    assert [r.raw_pattern for r in insensitive.rules] == ["Cache", "other"]


def test_directory_only_rules_never_match_files() -> None:
    ruleset = RuleSet.from_patterns(["wt-*/", "venv/", "/Users/mac/src/*/out/", "Library/Caches/"])
    assert all(rule.dir_only for rule in ruleset.rules)
    taxes = ("Users", "mac", "Documents", "wt-2023-taxes.pdf")
    assert ruleset.match(taxes, taxes, is_dir=False) is None
    worktree = ("Users", "mac", "src", "repo", "wt-1234")
    assert ruleset.match(worktree, worktree, is_dir=True) is not None
    out_file = ("Users", "mac", "src", "repo", "out")
    assert ruleset.match(out_file, out_file, is_dir=False) is None
    assert ruleset.match(out_file, out_file, is_dir=True) is not None
    # Unknown type (record errors without pathIsDirectory) is treated as a possible directory.
    assert ruleset.match(worktree, worktree) is not None
    # Descendants of a matched directory are removed even when they are files.
    inner = (*worktree, "main.c")
    assert ruleset.match_or_ancestor(inner, inner, is_dir=False) is not None
    assert ruleset.match_or_ancestor(taxes, taxes, is_dir=False) is None


def test_directory_only_flag_changes_fingerprint() -> None:
    assert (
        RuleSet.from_patterns(["venv"]).fingerprint != RuleSet.from_patterns(["venv/"]).fingerprint
    )


def test_shipped_core_preserves_personal_history() -> None:
    directory = Path(__file__).resolve().parents[1] / "rules"
    core = RuleSet.from_file(directory / "purge-rules.txt")
    aggressive = RuleSet.from_file(directory / "purge-rules-aggressive.txt")
    assert all(rule.dir_only for rule in (*core.rules, *aggressive.rules))
    for path in (
        ".gradle/gradle.properties",
        ".android/debug.keystore",
        ".docker/config.json",
        "Library/CloudStorage/X/Documents/Cache/letter",
        "Documents/wt-family-history/photo",
        "src/repo/scratch/notes.txt",
        "Library/Application Support/App/Cache/settings",
        "Documents/venv/notes",
        ".tart/vms/image",
        "Documents/build/notes",
        "src/repo/wt-feature/notes",
        "work/repo/build-debug/notes",
        ".claude/worktrees/project/notes",
        ".venvnotes/notes",
    ):
        parts = parse_posix_parts("/Users/test/" + path)
        assert core.match_or_ancestor(parts, (), is_dir=False) is None, path
    for path in (
        ".cache/uv",
        "Library/Developer/Xcode/DerivedData",
        "src/repo/.venv",
        "work/repo/.venv-311",
        ".gradle/caches",
        "Library/Containers/app/Data/Library/Caches",
        ".npm/_cacache",
    ):
        assert core.match(parse_posix_parts("/Users/test/" + path), (), is_dir=True), path


@pytest.mark.parametrize(
    "control", ["\u2028", "\u2029", "\x85", "\v", "\f", "\x1c", "\x7f", "\x90", "\t", "\r"]
)
def test_ambiguous_rule_line(tmp_path: Path, control: str) -> None:
    rule = "/Users/test/Build" + control + "Documents/"
    with pytest.raises(ArqRuleError):
        RuleSet.from_patterns([rule])
    path = tmp_path / "rules"
    path.write_bytes((rule + "\r\n").encode())
    with pytest.raises(ArqRuleError):
        RuleSet.from_file(path)
    path.write_bytes(b"Build/\r\nDocuments/\n")
    assert len(RuleSet.from_file(path).rules) == 2


def test_normalized_glob_code_points() -> None:
    for sensitive in (True, False):
        rules = RuleSet.from_patterns(["Café/", "Re\u0301sume\u0301/"], case_sensitive=sensitive)
        assert rules.match(("Cafe\u0301",), ())
        assert rules.match(("Résumé",), ())
    for pattern in ("[A-Z\u0301]/", "[!A\u030a]/", "[ß]/"):
        for sensitive in (False, True):
            with pytest.raises(ArqRuleError, match="Bracket"):
                RuleSet.from_patterns([pattern], case_sensitive=sensitive)
            with pytest.raises(ArqRuleError, match="Bracket"):
                RuleSet.from_patterns([], protected_patterns=[pattern], case_sensitive=sensitive)
    rules = RuleSet.from_patterns(["ß/", "ss/"], case_sensitive=False)
    assert rules.match(("s",), ()) is None
    assert rules.match(("ẞ",), ()) == rules.rules[0]
    assert rules.match(("ss",), ()) == rules.rules[0]
    with pytest.raises(ArqRuleError, match="case-insensitive"):
        RuleSet.from_patterns(["?/"], case_sensitive=False)
    wildcard = RuleSet.from_patterns(["?/"])
    assert wildcard.match(("ß",), ())
    assert wildcard.match(("ss",), ()) is None


def test_json_number_round_trip() -> None:
    assert parse_json_strict("1.20e-1") == 0.12
    for number in ("9007199254740993.0", "1e-999", "0.123456789012345678901"):
        with pytest.raises(ArqFormatError, match="round-trip"):
            parse_json_strict(number)


@pytest.mark.parametrize(
    "pattern", [" Documents/", "Documents/ ", "Documents/\u00a0", "Documents/\r"]
)
def test_untrimmed_rules(tmp_path: Path, pattern: str) -> None:
    path = tmp_path / "rules"
    path.write_bytes(pattern.encode())
    with pytest.raises(ArqRuleError):
        RuleSet.from_file(path)
    with pytest.raises(ArqRuleError):
        RuleSet.from_patterns([pattern])
