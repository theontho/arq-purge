"""Command-line interface for arq-purge."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from time import monotonic
from typing import Literal, TypeVar
from unicodedata import normalize

from . import __version__
from .blobs import DEFAULT_JOBS, PackConfig
from .errors import (
    ArqInvalidPasswordError,
    ArqPurgeError,
    ArqRuleError,
    ArqSafetyError,
    ArqVerificationError,
)
from .model import JsonObject, TreeVersion
from .removals import ProtectionConflicts
from .report import Progress, ProgressCallback, PurgeManifest, VerificationReport
from .rewriter import (
    BackupSetSummary,
    RewriteOptions,
    inspect_backup_set,
    rewrite_backup_set_detailed,
)
from .rules import RuleSet
from .storage import atomic_writer, validate_manifest_path
from .synthetic import build_realistic_bloat_dataset
from .verify import check_fresh, verify_backup_set

_T = TypeVar("_T")


class _CliUsageError(Exception):
    """CLI argument or invocation error mapped to exit code 2."""


def _ns_str(ns: argparse.Namespace, name: str) -> str:
    value: object = getattr(ns, name)
    if not isinstance(value, str):
        raise _CliUsageError(f"Invalid argument for {name}")
    return value


def _ns_opt_str(ns: argparse.Namespace, name: str) -> str | None:
    value: object = getattr(ns, name)
    if value is None or isinstance(value, str):
        return value
    raise _CliUsageError(f"Invalid argument for {name}")


def _ns_bool(ns: argparse.Namespace, name: str) -> bool:
    value: object = getattr(ns, name)
    if not isinstance(value, bool):
        raise _CliUsageError(f"Invalid boolean argument for {name}")
    return value


def _ns_int(ns: argparse.Namespace, name: str) -> int:
    value: object = getattr(ns, name)
    if type(value) is not int:
        raise _CliUsageError(f"Invalid integer argument for {name}")
    return value


def _max_unused_total(ns: argparse.Namespace) -> int | None:
    return None if ns.max_unused_total is None else _ns_int(ns, "max_unused_total")


def _ns_str_list(ns: argparse.Namespace, name: str) -> list[str]:
    value: object = getattr(ns, name)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _CliUsageError(f"Invalid list argument for {name}")
    return [item for item in value if isinstance(item, str)]


def _add_password_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--password-env",
        metavar="VAR",
        default=None,
        help="Read encryption password from environment variable VAR",
    )
    group.add_argument(
        "--password-stdin",
        action="store_true",
        default=False,
        help="Read encryption password as a single line from stdin",
    )


def _add_rule_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rules-file",
        action="append",
        default=[],
        metavar="PATH",
        help="Path to UTF-8 exclusion rules file (may be repeated)",
    )
    parser.add_argument(
        "--protect-file",
        action="append",
        metavar="PATH",
        help="Additional protected patterns (repeatable)",
    )
    parser.add_argument(
        "--no-default-protect", action="store_true", help="Disable shipped protected paths"
    )
    parser.add_argument(
        "--allow-protected-removal",
        action="append",
        metavar="PATH",
        help="Authorize an exact absolute, wildcard-free raw path (repeatable)",
    )
    parser.add_argument(
        "--allow-protected-removal-pattern",
        action="append",
        metavar="PATTERN",
        help="WARNING: authorize all matching paths across backup history",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Exclusion rule pattern (may be repeated)",
    )
    parser.add_argument(
        "--drop-folder",
        action="append",
        default=[],
        metavar="UUID",
        help="Backup folder UUID to drop completely (may be repeated)",
    )
    parser.add_argument(
        "--case-insensitive",
        action="store_true",
        default=False,
        help="Match exclusion patterns case-insensitively",
    )


def _jobs(value: str) -> int:
    jobs = int(value)
    if jobs < 1:
        raise argparse.ArgumentTypeError("--jobs must be positive")
    return jobs


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arq-purge",
        allow_abbrev=False,
        description="Non-destructive retroactive snapshot purger and pack compactor for Arq 7.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    fresh = subparsers.add_parser(
        "check-fresh",
        allow_abbrev=False,
        help="Check paused live inventory and strictly verify replacement against snapshot",
    )
    fresh.add_argument("--source-root", required=True, metavar="SNAP")
    fresh.add_argument("--live-root", required=True, metavar="LIVE")
    fresh.add_argument("--plan-uuid", required=True, metavar="UUID")
    fresh.add_argument("--new-root", dest="target_root", required=True, metavar="NEW")
    _add_rule_args(fresh)
    _add_password_args(fresh)
    fresh.set_defaults(strict_storage=True, json=False)

    inspect_p = subparsers.add_parser(
        "inspect",
        allow_abbrev=False,
        help="Inspect an Arq 7 backup set without modifying anything",
    )
    inspect_p.add_argument("--source-root", required=True, metavar="DIR")
    inspect_p.add_argument("--plan-uuid", required=True, metavar="UUID")
    _add_password_args(inspect_p)
    inspect_p.add_argument("--json", action="store_true", default=False)

    rewrite_p = subparsers.add_parser(
        "rewrite",
        allow_abbrev=False,
        help="Rewrite an Arq 7 backup set into a fresh output directory (dry-run by default)",
    )
    rewrite_p.add_argument("--source-root", required=True, metavar="DIR")
    rewrite_p.add_argument("--plan-uuid", required=True, metavar="UUID")
    _add_rule_args(rewrite_p)
    rewrite_p.add_argument("--output-root", default=None, metavar="DIR")
    mode_group = rewrite_p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Simulate rewrite and report savings without writing files (default)",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Write compacted output to --output-root",
    )
    rewrite_p.add_argument(
        "--trees-only",
        action="store_true",
        help="Dry-run only: check data, ACL and xattr bounds without verifying their contents",
    )
    rewrite_p.add_argument(
        "--group-readable",
        action="store_true",
        help="Publish directories as 0750 and files as 0640 (copy mode only)",
    )
    rewrite_p.add_argument(
        "--copy-mode",
        choices=("copy", "hardlink"),
        default="copy",
        help=(
            "copy (default) is strictly source-immutable; hardlink changes source "
            "st_nlink/st_ctime and is unsuitable for cutover"
        ),
    )
    rewrite_p.add_argument(
        "--manifest-out",
        default=None,
        metavar="PATH",
        help="Write JSON purge manifest to a new file outside both roots",
    )
    rewrite_p.add_argument(
        "--removed-report",
        default=None,
        metavar="PATH",
        help=(
            "Write removal roots (JSON lines, largest first) to a new private file "
            "outside both roots; allowed in dry-run so removals can be audited first"
        ),
    )
    rewrite_p.add_argument(
        "--conflicts-report",
        default=None,
        metavar="PATH",
        help=(
            "On protection conflicts, write every conflict (JSON lines: rule, removal root, "
            "protected path, path to authorize) to a new private file outside both roots"
        ),
    )
    _add_password_args(rewrite_p)
    rewrite_p.add_argument(
        "--removed-report-descendants",
        action="store_true",
        default=False,
        help="Also list every descendant of removal roots in --removed-report (may be large)",
    )
    rewrite_p.add_argument("--json", action="store_true", default=False)

    verify_p = subparsers.add_parser(
        "verify",
        allow_abbrev=False,
        help="Independently verify a target Arq 7 backup set",
    )
    verify_p.add_argument("--target-root", required=True, metavar="DIR")
    verify_p.add_argument("--plan-uuid", required=True, metavar="UUID")
    verify_p.add_argument(
        "--source-root",
        default=None,
        metavar="DIR",
        help="Also prove the target is exactly the source minus rule matches",
    )
    verify_p.add_argument(
        "--strict-storage",
        action="store_true",
        default=False,
        help=("Reject orphans and dead pack bytes except in verified copies from --source-root"),
    )
    _add_rule_args(verify_p)
    _add_password_args(verify_p)
    verify_p.add_argument("--json", action="store_true", default=False)

    for command in (rewrite_p, verify_p, fresh):
        command.add_argument(
            "--jobs",
            type=_jobs,
            default=DEFAULT_JOBS,
            metavar="N",
            help="Blob workers (default: min(4, CPU count); 1 disables threading)",
        )
        command.add_argument(
            "--max-unused-percent",
            type=int,
            default=10,
            choices=range(101),
            metavar="0-100",
            help="Maximum percentage of unused bytes in an unchanged source pack (default 10)",
        )
        command.add_argument(
            "--max-unused-total",
            type=int,
            choices=range(101),
            metavar="PERCENT",
            help="Allow unreferenced removed data within a total packed-byte budget (0-100, "
            "default off); per-pack limit still applies; implies --strict-storage on verify",
        )
        command.add_argument(
            "--progress", action="store_true", help="Print progress to stderr every five seconds"
        )

    synth_p = subparsers.add_parser(
        "generate-synthetic",
        allow_abbrev=False,
        help="Generate an artificial Arq 7 backup set strictly for testing and demos",
    )
    synth_p.add_argument("--output-root", required=True, metavar="DIR")
    synth_p.add_argument(
        "--tree-version",
        type=int,
        choices=(3, 4),
        default=3,
        help="Arq 7 binary tree version to generate (default: 3)",
    )
    synth_pw = synth_p.add_mutually_exclusive_group()
    synth_pw.add_argument(
        "--unencrypted",
        action="store_true",
        default=False,
        help="Generate an unencrypted synthetic backup set",
    )
    synth_pw.add_argument(
        "--password-env",
        metavar="VAR",
        default=None,
        help="Read encryption password from environment variable VAR",
    )
    synth_p.add_argument("--json", action="store_true", default=False)

    return parser


def _resolve_explicit_password(ns: argparse.Namespace) -> tuple[str | None, bool]:
    """Return (password, was_explicit). Never logs or echoes passwords."""
    env_var = _ns_opt_str(ns, "password_env")
    if env_var is not None:
        password = os.environ.get(env_var)
        if password is None:
            raise _CliUsageError("Password environment variable not set")
        return password, True
    if _ns_bool(ns, "password_stdin"):
        if sys.stdin.isatty():
            raise _CliUsageError("--password-stdin requires non-terminal stdin")
        line = sys.stdin.readline()
        if not line:
            raise _CliUsageError("No password received on stdin")
        return line.rstrip("\r\n"), True
    return None, False


def _run_with_password(ns: argparse.Namespace, action: Callable[[str | None], _T]) -> _T:
    password, explicit = _resolve_explicit_password(ns)
    if explicit:
        return action(password)
    try:
        return action(None)
    except ArqInvalidPasswordError:
        if not sys.stdin.isatty():
            raise _CliUsageError(
                "Encrypted backup set requires --password-env or --password-stdin"
            ) from None
        prompted = getpass.getpass("Encryption password: ")
        return action(prompted)


def _load_rules(ns: argparse.Namespace, *, require_nonempty: bool) -> RuleSet:
    rules_files = _ns_str_list(ns, "rules_file")
    excludes = _ns_str_list(ns, "exclude")
    drop_folders = _ns_str_list(ns, "drop_folder")
    case_sensitive = not _ns_bool(ns, "case_insensitive")

    def load(files: list[str], *, protection: bool = False) -> list[str]:
        patterns: list[str] = []
        for file_str in files:
            try:
                loaded = RuleSet.from_file(Path(file_str), case_sensitive=case_sensitive)
            except OSError as exc:
                raise _CliUsageError(f"Cannot read rules file: {file_str}") from exc
            if protection and not loaded.rules:
                raise _CliUsageError(f"Protection file has no active patterns: {file_str}")
            patterns.extend(rule.raw_pattern for rule in loaded.rules)
        return patterns

    protect_files = _ns_str_list(ns, "protect_file")
    if not _ns_bool(ns, "no_default_protect"):
        protect_files.insert(0, str(Path(__file__).with_name("protected-paths.txt")))
    patterns = load(rules_files)
    patterns.extend(excludes)

    if require_nonempty and not patterns and not drop_folders:
        raise _CliUsageError(
            "Rewrite requires at least one --rules-file, --exclude, or --drop-folder"
        )
    broad = _ns_str_list(ns, "allow_protected_removal_pattern")
    for pattern in broad:
        print(
            f"WARNING: broad protected removal pattern {pattern!r} can cover many paths",
            file=sys.stderr,
        )
    return RuleSet.from_patterns(
        patterns,
        allow_protected_removal_patterns=broad,
        drop_folder_uuids=drop_folders,
        protected_patterns=load(protect_files, protection=True),
        allow_protected_removal=_ns_str_list(ns, "allow_protected_removal"),
        case_sensitive=case_sensitive,
    )


def _print_inspect(summary: BackupSetSummary, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(summary.to_json_object(), indent=2, sort_keys=True))
        return
    print(f"Plan UUID: {summary.plan_uuid}")
    print(f"Backup Name: {summary.config.backup_name}")
    print(f"Computer: {summary.config.computer_name}")
    print(f"Encrypted: {'yes' if summary.config.is_encrypted else 'no'}")
    print(f"Blob ID Type: {summary.config.blob_identifier_type}")
    print(
        f"Records: {summary.total_records} total "
        f"({summary.complete_records} complete, {summary.incomplete_records} incomplete, "
        f"{summary.unsupported_records} unsupported)"
    )
    for folder in summary.folders:
        print(
            f"  Folder {folder.folder_uuid}: {folder.local_path} "
            f"({folder.name}) - {folder.total_records} records"
        )


def _progress_callback(ns: argparse.Namespace) -> ProgressCallback | None:
    if not _ns_bool(ns, "progress"):
        return None
    next_update = 0.0

    def report(status: Progress) -> None:
        nonlocal next_update
        now = monotonic()
        if now < next_update:
            return
        next_update = now + 5
        print(
            f"{status.phase}: records {status.records_done}/{status.records_total}, "
            f"trees {status.trees_written}, blobs {status.blobs_migrated}, "
            f"bytes read {status.bytes_read}",
            file=sys.stderr,
        )

    return report


def _print_manifest(manifest: PurgeManifest, *, as_json: bool) -> None:
    if as_json:
        print(manifest.to_json_str())
        return
    total_before = (
        "unknown"
        if any(f.logical_bytes_before is None for f in manifest.folders)
        else str(sum(f.logical_bytes_before or 0 for f in manifest.folders))
    )
    total_after = sum(f.logical_bytes_after for f in manifest.folders)
    files_removed = sum(f.files_removed for f in manifest.folders)
    dirs_removed = sum(f.dirs_removed for f in manifest.folders)
    errors_removed = sum(f.errors_removed for f in manifest.folders)
    print(f"Mode: {manifest.mode}")
    print(f"Plan UUID: {manifest.plan_uuid}")
    print(f"Logical Bytes: {total_before} -> {total_after}")
    source, output = manifest.source_stored_bytes, manifest.output_stored_bytes
    print(f"Storage: {source} -> {output} (frees {source - output})")
    print(
        f"Removal roots across all snapshots: {files_removed} files, {dirs_removed} dirs, "
        f"{errors_removed} record errors"
    )
    print("WARNING: review all protected removal authorizations before cutover")
    print(f"Authorized protected removals: {len(manifest.allowed_removal_roots)}")
    for path in manifest.allowed_removal_roots:
        print(f"  {path!r}")
    print(f"Bypassed protected paths: {len(manifest.bypassed_protected_paths)}")
    for path in manifest.bypassed_protected_paths:
        print(f"  {path!r}")
    pm = manifest.pack_migration
    print(
        f"Output Objects: {pm.output_blob_packs} blob packs, "
        f"{pm.output_large_blob_packs} large packs, "
        f"{pm.output_tree_packs} tree packs, "
        f"{pm.migrated_unpacked_blobs} unpacked blobs"
    )
    print(
        f"Kept {pm.kept_packs} packs ({pm.kept_pack_bytes} bytes, {pm.kept_dead_bytes} unused); "
        f"new pack bytes: {pm.migrated_packed_bytes + pm.output_tree_bytes}; "
        f"reused trees: {pm.reused_trees}"
    )
    if manifest.mode == "dry_run":
        for reason, count in pm.move_reason_counts:
            print(f"  Moved packs ({reason}): {count}")
        print(f"Source pack dead fractions (packs with removals: {pm.packs_with_removals})")
        for bucket in pm.dead_fraction_histogram:
            print(
                f"  through {bucket.through_percent}%: packs={bucket.packs} "
                f"stored_bytes={bucket.stored_bytes} dead_bytes={bucket.dead_bytes}"
            )
    for folder in manifest.folders:
        before = folder.logical_bytes_before
        status = "DROPPED" if folder.dropped else f"{folder.records_rewritten} rewritten"
        print(
            f"  Folder {folder.folder_uuid} ({folder.local_path}): {status}, "
            f"bytes {before if before is not None else 'unknown'} -> {folder.logical_bytes_after}"
        )
    if manifest.verification is not None:
        v = manifest.verification
        print(
            f"Verification: {'PASSED' if v.passed else 'FAILED'} "
            f"(records={v.records_checked}, trees={v.trees_checked}, "
            f"blobs={v.blobs_checked}, orphans={v.orphan_files_found})"
        )


def _print_verification(report: VerificationReport, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.to_json_object(), indent=2, sort_keys=True))
        return
    print(f"Verification: {'PASSED' if report.passed else 'FAILED'}")
    print(
        f"Checked: {report.records_checked} records, {report.trees_checked} trees, "
        f"{report.blobs_checked} blobs, {report.pack_files_checked} packs, "
        f"{report.unpacked_files_checked} unpacked"
    )
    print(
        f"Findings: {report.excluded_paths_found} excluded paths, "
        f"{report.orphan_files_found} orphan files, "
        f"{report.unreferenced_pack_bytes:,} dead bytes inside packs"
    )
    for err in report.errors:
        print(f"Error: {err}", file=sys.stderr)


def _cmd_inspect(ns: argparse.Namespace) -> int:
    source_root = Path(_ns_str(ns, "source_root"))
    plan_uuid = _ns_str(ns, "plan_uuid")
    as_json = _ns_bool(ns, "json")
    summary = _run_with_password(
        ns,
        lambda pw: inspect_backup_set(source_root, plan_uuid, password=pw),
    )
    _print_inspect(summary, as_json=as_json)
    return 0


def _cmd_rewrite(ns: argparse.Namespace) -> int:
    source_root = Path(_ns_str(ns, "source_root"))
    plan_uuid = _ns_str(ns, "plan_uuid")
    apply_mode = _ns_bool(ns, "apply")
    output_str = _ns_opt_str(ns, "output_root")
    output_root = Path(output_str) if output_str is not None else None
    trees_only = _ns_bool(ns, "trees_only")
    if apply_mode and trees_only:
        raise _CliUsageError("--trees-only cannot be combined with --apply")
    if apply_mode and output_root is None:
        raise _CliUsageError("--apply requires --output-root")
    copy_mode_raw = _ns_str(ns, "copy_mode")
    copy_mode: Literal["copy", "hardlink"] = "hardlink" if copy_mode_raw == "hardlink" else "copy"
    manifest_out_str = _ns_opt_str(ns, "manifest_out")
    manifest_path = Path(manifest_out_str) if manifest_out_str is not None else None
    if manifest_path is not None:
        validate_manifest_path(manifest_path, source_root, output_root)
    report_str = _ns_opt_str(ns, "removed_report")
    report_path = Path(report_str) if report_str is not None else None
    if report_path is not None:
        validate_manifest_path(report_path, source_root, output_root)
        if (
            manifest_path is not None
            and normalize("NFC", manifest_path.name).casefold()
            == normalize("NFC", report_path.name).casefold()
            and report_path.parent.samefile(manifest_path.parent)
        ):
            raise _CliUsageError("--manifest-out and --removed-report must differ")
    conflicts_str = _ns_opt_str(ns, "conflicts_report")
    conflicts_path = Path(conflicts_str) if conflicts_str is not None else None
    if conflicts_path is not None:
        validate_manifest_path(conflicts_path, source_root, output_root)
        others = [p for p in (manifest_path, report_path) if p is not None]
        if any(
            normalize("NFC", conflicts_path.name).casefold()
            == normalize("NFC", other.name).casefold()
            and conflicts_path.parent.samefile(other.parent)
            for other in others
        ):
            raise _CliUsageError("--conflicts-report must differ from the other reports")
    descendants = _ns_bool(ns, "removed_report_descendants")
    if descendants and report_path is None:
        raise _CliUsageError("--removed-report-descendants requires --removed-report")
    as_json = _ns_bool(ns, "json")

    rules = _load_rules(ns, require_nonempty=True)
    progress = _progress_callback(ns)
    options = RewriteOptions(
        dry_run=not apply_mode,
        jobs=_ns_int(ns, "jobs"),
        read_data=not trees_only,
        publish_mode="group-readable" if _ns_bool(ns, "group_readable") else "private",
        pack_config=PackConfig(
            copy_mode=copy_mode,
            max_unused_percent=_ns_int(ns, "max_unused_percent"),
            max_unused_total=_max_unused_total(ns),
        ),
        removed_report_descendants=descendants,
        collect_removed_paths=report_path is not None,
    )
    try:
        result = _run_with_password(
            ns,
            lambda pw: rewrite_backup_set_detailed(
                source_root,
                plan_uuid,
                rules,
                output_root=output_root,
                password=pw,
                options=options,
                progress=progress,
            ),
        )
    except ProtectionConflicts as conflicts:
        if conflicts_path is not None:
            validate_manifest_path(conflicts_path, source_root, output_root)
            with atomic_writer(conflicts_path) as stream:
                for item in sorted(conflicts.conflicts, key=lambda c: (c.root, c.protected)):
                    record = {
                        "rule": item.rule,
                        "removal_root": item.root,
                        "protected_path": item.protected,
                        "authorize": item.authorize,
                    }
                    stream.write((json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
            print(
                f"Protection conflicts report: {len(conflicts.conflicts)} entries -> "
                f"{conflicts_path}",
                file=sys.stderr,
            )
        raise
    manifest = result.manifest
    for warning in manifest.warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    if report_path is not None:
        try:
            validate_manifest_path(report_path, source_root, output_root)
            with atomic_writer(report_path) as stream:
                for entry in result.removed_paths:
                    line = json.dumps(entry.to_json_object(), sort_keys=True) + "\n"
                    stream.write(line.encode("utf-8"))
        except (ArqPurgeError, OSError, ValueError) as exc:
            prefix = "Backup output was already published; " if apply_mode else ""
            print(f"{prefix}removal roots report write failed: {exc}", file=sys.stderr)
            return 1
        print(
            f"Removal roots report: {len(result.removed_paths)} entries -> {report_path}",
            file=sys.stderr if as_json else sys.stdout,
        )
        preview = () if as_json else result.removed_paths[:10]
        for entry in preview:
            size = "unknown" if entry.max_item_size is None else f"{entry.max_item_size:,}"
            print(
                f"  {size:>15} B  {entry.kind}  {entry.snapshots:>4} snaps  "
                f"[{entry.rule}]  {entry.path}"
            )
    if manifest_path is not None:
        try:
            validate_manifest_path(manifest_path, source_root, output_root)
            with atomic_writer(manifest_path) as stream:
                stream.write((manifest.to_json_str() + "\n").encode("utf-8"))
        except (ArqPurgeError, OSError, ValueError) as exc:
            prefix = "Backup output was already published; " if apply_mode else ""
            print(
                f"{prefix}manifest write failed: {exc}",
                file=sys.stderr,
            )
            return 1
    _print_manifest(manifest, as_json=as_json)
    return 0


def _cmd_verify(ns: argparse.Namespace) -> int:
    target_root = Path(_ns_str(ns, "target_root"))
    plan_uuid = _ns_str(ns, "plan_uuid")
    as_json = _ns_bool(ns, "json")
    rules = _load_rules(ns, require_nonempty=False)
    source_str = _ns_opt_str(ns, "source_root")
    progress = _progress_callback(ns)

    def verify(password: str | None) -> VerificationReport:
        if _ns_str(ns, "command") == "check-fresh":
            assert source_str is not None
            return check_fresh(
                Path(source_str),
                Path(_ns_str(ns, "live_root")),
                target_root,
                plan_uuid,
                rules,
                password=password,
                progress=progress,
                jobs=_ns_int(ns, "jobs"),
                max_unused_percent=_ns_int(ns, "max_unused_percent"),
                max_unused_total=_max_unused_total(ns),
            )
        return verify_backup_set(
            target_root,
            plan_uuid,
            password=password,
            rules=rules,
            progress=progress,
            strict_storage=_ns_bool(ns, "strict_storage"),
            jobs=_ns_int(ns, "jobs"),
            max_unused_percent=_ns_int(ns, "max_unused_percent"),
            max_unused_total=_max_unused_total(ns),
            source_root=Path(source_str) if source_str is not None else None,
        )

    report = _run_with_password(ns, verify)
    _print_verification(report, as_json=as_json)
    if not as_json and source_str is not None and report.passed:
        print(
            f"Source equivalence: PASSED ({report.source_records_compared} records, "
            f"{report.source_trees_compared} trees compared)"
        )
    return 0 if report.passed else 1


def _cmd_generate_synthetic(ns: argparse.Namespace) -> int:
    output_root = Path(_ns_str(ns, "output_root"))
    version_int = _ns_int(ns, "tree_version")
    tree_version: TreeVersion = 4 if version_int == 4 else 3
    unencrypted = _ns_bool(ns, "unencrypted")
    env_var = _ns_opt_str(ns, "password_env")
    as_json = _ns_bool(ns, "json")

    if unencrypted:
        built = build_realistic_bloat_dataset(
            output_root,
            password=None,
            tree_version=tree_version,
        )
    elif env_var is not None:
        password = os.environ.get(env_var)
        if password is None:
            raise _CliUsageError("Password environment variable not set")
        built = build_realistic_bloat_dataset(
            output_root,
            password=password,
            tree_version=tree_version,
        )
    else:
        built = build_realistic_bloat_dataset(
            output_root,
            tree_version=tree_version,
        )

    if as_json:
        folders_json: JsonObject = dict(built.folder_uuids)
        payload: JsonObject = {
            "output_root": str(built.root),
            "plan_uuid": built.plan_uuid,
            "is_encrypted": built.is_encrypted,
            "tree_version": built.tree_version,
            "blob_identifier_type": built.blob_identifier_type,
            "folders": folders_json,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Generated synthetic Arq 7 backup set at: {built.root}")
        print(f"Plan UUID: {built.plan_uuid}")
        print(f"Encrypted: {'yes' if built.is_encrypted else 'no'}")
        print(f"Tree Version: {built.tree_version}")
        for name, uuid in built.folder_uuids.items():
            print(f"  Folder {uuid}: {name}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    if any(arg == "--password" or arg.startswith("--password=") for arg in args):
        print("Error: plaintext password arguments are not supported", file=sys.stderr)
        return 2
    parser = _build_parser()
    try:
        ns = parser.parse_args(args)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 2

    command = _ns_str(ns, "command")
    try:
        if command == "check-fresh":
            snapshot = Path(_ns_str(ns, "source_root"))
            live = Path(_ns_str(ns, "live_root"))
            replacement = Path(_ns_str(ns, "target_root"))
            print(f"Snapshot: {snapshot}; live: {live}; replacement: {replacement}")
            result = _cmd_verify(ns)
            print("Snapshot and live plan inventories match")
            return result
        if command == "inspect":
            return _cmd_inspect(ns)
        if command == "rewrite":
            return _cmd_rewrite(ns)
        if command == "verify":
            return _cmd_verify(ns)
        if command == "generate-synthetic":
            return _cmd_generate_synthetic(ns)
        raise _CliUsageError(f"Unknown command: {command}")
    except (_CliUsageError, ArqSafetyError, ArqRuleError, ArqInvalidPasswordError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (ArqVerificationError, ArqPurgeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
