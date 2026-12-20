"""Typed metrics and JSON manifests. Explicit overrides identify removal roots."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from time import monotonic
from typing import Literal, TypeAlias

from .errors import ArqFormatError
from .format import (
    parse_json_strict,
    require_bool,
    require_list,
    require_object,
    require_str,
    require_uint,
)
from .model import JsonObject, JsonValue

PurgeMode: TypeAlias = Literal["dry_run", "apply"]


ProgressPhase: TypeAlias = Literal["rewrite", "verify", "compare"]


@dataclass(frozen=True, slots=True)
class Progress:
    """Phase-local counts. In read-only phases trees/blobs count checks, not writes."""

    phase: ProgressPhase
    records_done: int
    records_total: int
    trees_written: int
    blobs_migrated: int
    bytes_read: int


ProgressCallback: TypeAlias = Callable[[Progress], None]


class ProgressTracker:
    """Report each completed record and periodic updates within large snapshots."""

    def __init__(self, callback: ProgressCallback, phase: ProgressPhase, total: int) -> None:
        self.callback = callback
        self.phase = phase
        self.total = total
        self.done = self.trees = self.blobs = self.bytes_read = 0
        self.next_update = monotonic() + 1
        self.emit()

    def emit(self) -> None:
        self.callback(
            Progress(self.phase, self.done, self.total, self.trees, self.blobs, self.bytes_read)
        )

    def read(self, size: int) -> None:
        self.bytes_read += size
        now = monotonic()
        if now >= self.next_update:
            self.next_update = now + 1
            self.emit()

    def record_done(self) -> None:
        self.done += 1
        self.emit()


def _require_field(obj: JsonObject, key: str) -> JsonValue:
    if key not in obj:
        raise ArqFormatError(f"Missing manifest field: {key}")
    return obj[key]


def _require_str_tuple(value: JsonValue, name: str) -> tuple[str, ...]:
    items = require_list(value, name)
    return tuple(require_str(item, f"{name}[]") for item in items)


@dataclass(frozen=True, slots=True)
class RuleHitStat:
    pattern: str
    removed_entries: int
    removed_logical_bytes: int

    def to_json_object(self) -> JsonObject:
        return {
            "pattern": self.pattern,
            "removed_entries": self.removed_entries,
            "removed_logical_bytes": self.removed_logical_bytes,
        }

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> RuleHitStat:
        return cls(
            pattern=require_str(_require_field(obj, "pattern"), "pattern"),
            removed_entries=require_uint(_require_field(obj, "removed_entries"), "removed_entries"),
            removed_logical_bytes=require_uint(
                _require_field(obj, "removed_logical_bytes"), "removed_logical_bytes"
            ),
        )


@dataclass(frozen=True, slots=True)
class FolderRewriteReport:
    folder_uuid: str
    local_path: str
    dropped: bool
    records_discovered: int
    records_rewritten: int
    records_incomplete: int
    files_removed: int
    dirs_removed: int
    deleted_nodes_removed: int
    errors_removed: int
    logical_bytes_before: int | None
    logical_bytes_after: int

    def to_json_object(self) -> JsonObject:
        return {
            "deleted_nodes_removed": self.deleted_nodes_removed,
            "dirs_removed": self.dirs_removed,
            "dropped": self.dropped,
            "errors_removed": self.errors_removed,
            "files_removed": self.files_removed,
            "folder_uuid": self.folder_uuid,
            "local_path": self.local_path,
            "logical_bytes_after": self.logical_bytes_after,
            "logical_bytes_before": self.logical_bytes_before,
            "records_discovered": self.records_discovered,
            "records_incomplete": self.records_incomplete,
            "records_rewritten": self.records_rewritten,
        }

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> FolderRewriteReport:
        return cls(
            folder_uuid=require_str(_require_field(obj, "folder_uuid"), "folder_uuid"),
            local_path=require_str(_require_field(obj, "local_path"), "local_path"),
            dropped=require_bool(_require_field(obj, "dropped"), "dropped"),
            records_discovered=require_uint(
                _require_field(obj, "records_discovered"), "records_discovered"
            ),
            records_rewritten=require_uint(
                _require_field(obj, "records_rewritten"), "records_rewritten"
            ),
            records_incomplete=require_uint(
                _require_field(obj, "records_incomplete"), "records_incomplete"
            ),
            files_removed=require_uint(_require_field(obj, "files_removed"), "files_removed"),
            dirs_removed=require_uint(_require_field(obj, "dirs_removed"), "dirs_removed"),
            deleted_nodes_removed=require_uint(
                _require_field(obj, "deleted_nodes_removed"), "deleted_nodes_removed"
            ),
            errors_removed=require_uint(_require_field(obj, "errors_removed"), "errors_removed"),
            logical_bytes_before=None
            if _require_field(obj, "logical_bytes_before") is None
            else require_uint(_require_field(obj, "logical_bytes_before"), "logical_bytes_before"),
            logical_bytes_after=require_uint(
                _require_field(obj, "logical_bytes_after"), "logical_bytes_after"
            ),
        )


@dataclass(frozen=True, slots=True)
class PackBucket:
    through_percent: int
    packs: int
    stored_bytes: int
    dead_bytes: int

    def to_json_object(self) -> JsonObject:
        return {
            "through_percent": self.through_percent,
            "packs": self.packs,
            "stored_bytes": self.stored_bytes,
            "dead_bytes": self.dead_bytes,
        }

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> PackBucket:
        return cls(
            require_uint(obj.get("through_percent")),
            require_uint(obj.get("packs")),
            require_uint(obj.get("stored_bytes")),
            require_uint(obj.get("dead_bytes")),
        )


@dataclass(frozen=True, slots=True)
class PackMigrationReport:
    source_pack_files_referenced: int
    output_blob_packs: int
    output_large_blob_packs: int
    output_tree_packs: int
    migrated_packed_blobs: int
    migrated_packed_bytes: int
    migrated_unpacked_blobs: int
    migrated_unpacked_bytes: int
    output_trees_written: int
    output_tree_bytes: int
    tree_rewrite_cache_hits: int
    tree_dedup_hits: int
    max_unused_percent: int = 0
    kept_packs: int = 0
    kept_pack_bytes: int = 0
    kept_dead_bytes: int = 0
    copy_file_range_bytes: int = 0
    buffered_copy_bytes: int = 0
    kept_packed_blobs: int = 0
    reused_trees: int = 0
    max_unused_total: int | None = None
    kept_removed_bytes: int = 0
    packs_with_removals: int = 0
    dead_fraction_histogram: tuple[PackBucket, ...] = ()
    move_reason_counts: tuple[tuple[str, int], ...] = ()

    def to_json_object(self) -> JsonObject:
        return {
            "migrated_packed_blobs": self.migrated_packed_blobs,
            "migrated_packed_bytes": self.migrated_packed_bytes,
            "migrated_unpacked_blobs": self.migrated_unpacked_blobs,
            "migrated_unpacked_bytes": self.migrated_unpacked_bytes,
            "output_blob_packs": self.output_blob_packs,
            "output_large_blob_packs": self.output_large_blob_packs,
            "output_tree_bytes": self.output_tree_bytes,
            "output_tree_packs": self.output_tree_packs,
            "output_trees_written": self.output_trees_written,
            "source_pack_files_referenced": self.source_pack_files_referenced,
            "tree_dedup_hits": self.tree_dedup_hits,
            "max_unused_percent": self.max_unused_percent,
            "max_unused_total": self.max_unused_total,
            "kept_removed_bytes": self.kept_removed_bytes,
            "packs_with_removals": self.packs_with_removals,
            "move_reason_counts": dict(self.move_reason_counts),
            "dead_fraction_histogram": [b.to_json_object() for b in self.dead_fraction_histogram],
            "kept_packs": self.kept_packs,
            "kept_pack_bytes": self.kept_pack_bytes,
            "kept_dead_bytes": self.kept_dead_bytes,
            "copy_file_range_bytes": self.copy_file_range_bytes,
            "buffered_copy_bytes": self.buffered_copy_bytes,
            "kept_packed_blobs": self.kept_packed_blobs,
            "reused_trees": self.reused_trees,
            "tree_rewrite_cache_hits": self.tree_rewrite_cache_hits,
        }

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> PackMigrationReport:
        return cls(
            source_pack_files_referenced=require_uint(
                _require_field(obj, "source_pack_files_referenced"),
                "source_pack_files_referenced",
            ),
            output_blob_packs=require_uint(
                _require_field(obj, "output_blob_packs"), "output_blob_packs"
            ),
            output_large_blob_packs=require_uint(
                _require_field(obj, "output_large_blob_packs"), "output_large_blob_packs"
            ),
            output_tree_packs=require_uint(
                _require_field(obj, "output_tree_packs"), "output_tree_packs"
            ),
            migrated_packed_blobs=require_uint(
                _require_field(obj, "migrated_packed_blobs"), "migrated_packed_blobs"
            ),
            migrated_packed_bytes=require_uint(
                _require_field(obj, "migrated_packed_bytes"), "migrated_packed_bytes"
            ),
            migrated_unpacked_blobs=require_uint(
                _require_field(obj, "migrated_unpacked_blobs"), "migrated_unpacked_blobs"
            ),
            migrated_unpacked_bytes=require_uint(
                _require_field(obj, "migrated_unpacked_bytes"), "migrated_unpacked_bytes"
            ),
            output_trees_written=require_uint(
                _require_field(obj, "output_trees_written"), "output_trees_written"
            ),
            output_tree_bytes=require_uint(
                _require_field(obj, "output_tree_bytes"), "output_tree_bytes"
            ),
            tree_rewrite_cache_hits=require_uint(
                _require_field(obj, "tree_rewrite_cache_hits"), "tree_rewrite_cache_hits"
            ),
            max_unused_percent=require_uint(obj.get("max_unused_percent", 0), "max_unused_percent"),
            max_unused_total=None
            if obj.get("max_unused_total") is None
            else require_uint(obj["max_unused_total"]),
            kept_removed_bytes=require_uint(obj.get("kept_removed_bytes", 0)),
            move_reason_counts=tuple(
                (reason, require_uint(count))
                for reason, count in sorted(
                    require_object(obj.get("move_reason_counts", {})).items()
                )
            ),
            packs_with_removals=require_uint(obj.get("packs_with_removals", 0)),
            dead_fraction_histogram=tuple(
                PackBucket.from_json_object(require_object(b))
                for b in require_list(obj.get("dead_fraction_histogram", []))
            ),
            kept_packs=require_uint(obj.get("kept_packs", 0), "kept_packs"),
            kept_pack_bytes=require_uint(obj.get("kept_pack_bytes", 0), "kept_pack_bytes"),
            kept_dead_bytes=require_uint(obj.get("kept_dead_bytes", 0), "kept_dead_bytes"),
            copy_file_range_bytes=require_uint(
                obj.get("copy_file_range_bytes", 0), "copy_file_range_bytes"
            ),
            buffered_copy_bytes=require_uint(
                obj.get("buffered_copy_bytes", 0), "buffered_copy_bytes"
            ),
            kept_packed_blobs=require_uint(obj.get("kept_packed_blobs", 0), "kept_packed_blobs"),
            reused_trees=require_uint(obj.get("reused_trees", 0), "reused_trees"),
            tree_dedup_hits=require_uint(_require_field(obj, "tree_dedup_hits"), "tree_dedup_hits"),
        )


@dataclass(frozen=True, slots=True)
class VerificationReport:
    passed: bool
    records_checked: int
    trees_checked: int
    blobs_checked: int
    pack_files_checked: int
    unpacked_files_checked: int
    excluded_paths_found: int
    orphan_files_found: int
    errors: tuple[str, ...] = ()
    source_records_compared: int = 0
    source_trees_compared: int = 0
    unreferenced_pack_bytes: int = 0

    def to_json_object(self) -> JsonObject:
        errors_json: list[JsonValue] = list(self.errors)
        return {
            "blobs_checked": self.blobs_checked,
            "errors": errors_json,
            "excluded_paths_found": self.excluded_paths_found,
            "orphan_files_found": self.orphan_files_found,
            "pack_files_checked": self.pack_files_checked,
            "passed": self.passed,
            "records_checked": self.records_checked,
            "source_records_compared": self.source_records_compared,
            "source_trees_compared": self.source_trees_compared,
            "trees_checked": self.trees_checked,
            "unpacked_files_checked": self.unpacked_files_checked,
            "unreferenced_pack_bytes": self.unreferenced_pack_bytes,
        }

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> VerificationReport:
        return cls(
            passed=require_bool(_require_field(obj, "passed"), "passed"),
            records_checked=require_uint(_require_field(obj, "records_checked"), "records_checked"),
            trees_checked=require_uint(_require_field(obj, "trees_checked"), "trees_checked"),
            blobs_checked=require_uint(_require_field(obj, "blobs_checked"), "blobs_checked"),
            pack_files_checked=require_uint(
                _require_field(obj, "pack_files_checked"), "pack_files_checked"
            ),
            unpacked_files_checked=require_uint(
                _require_field(obj, "unpacked_files_checked"), "unpacked_files_checked"
            ),
            excluded_paths_found=require_uint(
                _require_field(obj, "excluded_paths_found"), "excluded_paths_found"
            ),
            orphan_files_found=require_uint(
                _require_field(obj, "orphan_files_found"), "orphan_files_found"
            ),
            errors=_require_str_tuple(_require_field(obj, "errors"), "errors"),
            source_records_compared=require_uint(
                obj.get("source_records_compared", 0), "source_records_compared"
            ),
            source_trees_compared=require_uint(
                obj.get("source_trees_compared", 0), "source_trees_compared"
            ),
            unreferenced_pack_bytes=require_uint(
                obj.get("unreferenced_pack_bytes", 0), "unreferenced_pack_bytes"
            ),
        )


def _require_mode(value: JsonValue) -> PurgeMode:
    mode = require_str(value, "mode")
    if mode == "dry_run":
        return "dry_run"
    if mode == "apply":
        return "apply"
    raise ArqFormatError(f"Unsupported manifest mode: {mode}")


@dataclass(slots=True)
class PhaseIO:
    """Logical file-content transfers, independent of OS caching or cloning."""

    bytes_read: int = 0
    bytes_written: int = 0

    def to_json_object(self) -> JsonObject:
        return {"bytes_read": self.bytes_read, "bytes_written": self.bytes_written}

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> PhaseIO:
        return cls(require_uint(obj.get("bytes_read")), require_uint(obj.get("bytes_written")))


@dataclass(frozen=True, slots=True)
class PurgeManifest:
    tool_version: str
    mode: PurgeMode
    plan_uuid: str
    config_fingerprint: str
    ruleset_fingerprint: str
    folders: tuple[FolderRewriteReport, ...]
    pack_migration: PackMigrationReport
    rule_hits: tuple[RuleHitStat, ...]
    verification: VerificationReport | None = None
    warnings: tuple[str, ...] = ()
    source_stored_bytes: int = 0
    source_referenced_bytes: int = 0
    output_stored_bytes: int = 0
    allow_protected_removal: tuple[str, ...] = ()
    allow_protected_removal_patterns: tuple[str, ...] = ()
    bypassed_protected_paths: tuple[str, ...] = ()
    allowed_removal_roots: tuple[str, ...] = ()
    phase_io: dict[str, PhaseIO] = field(default_factory=dict)

    def to_json_object(self) -> JsonObject:
        folders_json: list[JsonValue] = [folder.to_json_object() for folder in self.folders]
        rule_hits_json: list[JsonValue] = [hit.to_json_object() for hit in self.rule_hits]
        warnings_json: list[JsonValue] = list(self.warnings)
        return {
            "config_fingerprint": self.config_fingerprint,
            "allow_protected_removal": list(self.allow_protected_removal),
            "allow_protected_removal_patterns": list(self.allow_protected_removal_patterns),
            "bypassed_protected_paths": list(self.bypassed_protected_paths),
            "allowed_removal_roots": list(self.allowed_removal_roots),
            "folders": folders_json,
            "mode": self.mode,
            "phase_io": {name: stats.to_json_object() for name, stats in self.phase_io.items()},
            "pack_migration": self.pack_migration.to_json_object(),
            "plan_uuid": self.plan_uuid,
            "rule_hits": rule_hits_json,
            "ruleset_fingerprint": self.ruleset_fingerprint,
            "tool_version": self.tool_version,
            "verification": (
                self.verification.to_json_object() if self.verification is not None else None
            ),
            "warnings": warnings_json,
            "source_stored_bytes": self.source_stored_bytes,
            "source_referenced_bytes": self.source_referenced_bytes,
            "output_stored_bytes": self.output_stored_bytes,
        }

    def to_json_str(self) -> str:
        return json.dumps(self.to_json_object(), indent=2, sort_keys=True)

    @classmethod
    def from_json_object(cls, obj: JsonObject) -> PurgeManifest:
        folders_raw = require_list(_require_field(obj, "folders"), "folders")
        folders = tuple(
            FolderRewriteReport.from_json_object(require_object(item, "folders[]"))
            for item in folders_raw
        )
        rule_hits_raw = require_list(_require_field(obj, "rule_hits"), "rule_hits")
        rule_hits = tuple(
            RuleHitStat.from_json_object(require_object(item, "rule_hits[]"))
            for item in rule_hits_raw
        )
        verification_raw = _require_field(obj, "verification")
        verification = (
            None
            if verification_raw is None
            else VerificationReport.from_json_object(
                require_object(verification_raw, "verification")
            )
        )
        return cls(
            tool_version=require_str(_require_field(obj, "tool_version"), "tool_version"),
            phase_io={
                name: PhaseIO.from_json_object(require_object(value))
                for name, value in require_object(obj.get("phase_io", {})).items()
            },
            mode=_require_mode(_require_field(obj, "mode")),
            plan_uuid=require_str(_require_field(obj, "plan_uuid"), "plan_uuid"),
            config_fingerprint=require_str(
                _require_field(obj, "config_fingerprint"), "config_fingerprint"
            ),
            ruleset_fingerprint=require_str(
                _require_field(obj, "ruleset_fingerprint"), "ruleset_fingerprint"
            ),
            folders=folders,
            pack_migration=PackMigrationReport.from_json_object(
                require_object(_require_field(obj, "pack_migration"), "pack_migration")
            ),
            rule_hits=rule_hits,
            verification=verification,
            source_stored_bytes=require_uint(
                obj.get("source_stored_bytes", 0), "source_stored_bytes"
            ),
            source_referenced_bytes=require_uint(
                obj.get("source_referenced_bytes", 0), "source_referenced_bytes"
            ),
            output_stored_bytes=require_uint(
                obj.get("output_stored_bytes", 0), "output_stored_bytes"
            ),
            allow_protected_removal=_require_str_tuple(
                obj.get("allow_protected_removal", []), "allow_protected_removal"
            ),
            allow_protected_removal_patterns=_require_str_tuple(
                obj.get("allow_protected_removal_patterns", []), "allow_protected_removal_patterns"
            ),
            bypassed_protected_paths=_require_str_tuple(
                obj.get("bypassed_protected_paths", []), "bypassed_protected_paths"
            ),
            allowed_removal_roots=_require_str_tuple(
                obj.get("allowed_removal_roots", []), "allowed_removal_roots"
            ),
            warnings=_require_str_tuple(_require_field(obj, "warnings"), "warnings"),
        )

    @classmethod
    def from_json_str(cls, text: str) -> PurgeManifest:
        obj = require_object(parse_json_strict(text), "manifest")
        return cls.from_json_object(obj)
