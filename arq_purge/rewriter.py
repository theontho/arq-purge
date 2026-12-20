"""Path-sensitive snapshot rewriting with private staging and exclusive publication."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal, TypeAlias

from . import __version__
from .blobs import DEFAULT_JOBS, BlobMigrator, PackConfig, PhysicalKey
from .compare import compare_with_source
from .errors import ArqFormatError, ArqRuleError, ArqSafetyError
from .format import (
    decode_tree,
    encode_backup_record,
    encode_tree,
    patch_backup_record_json,
    require_uint,
)
from .model import (
    BackupConfig,
    BlobLoc,
    JsonObject,
    JsonValue,
    Node,
    PathParts,
    Tree,
)
from .packing import PackDiagnostics, plan_packs
from .removals import (
    Authorizations,
    ProtectionConflict,
    ProtectionConflicts,
    RemovalAudit,
    RemovedEntry,
    checked_children,
)
from .report import (
    FolderRewriteReport,
    PhaseIO,
    ProgressCallback,
    ProgressTracker,
    PurgeManifest,
    RuleHitStat,
    VerificationReport,
)
from .rules import CompiledRule, LogicalPath, PathIds, RuleSet
from .storage import (
    PACK_NAMESPACES,
    cleanup_staging_dir,
    create_private_staging_dir,
    prepare_group_readable_staging,
    publish_staging_dir,
    record_inventory_stats,
    stage_bytes,
    staged_directory,
    validate_source_and_output_roots,
)
from .verify import (
    FolderInventory,
    Inventory,
    assert_verified,
    check_dropped_folder_metadata,
    check_proof_versions,
    filter_errors,
    object_file_stats,
    read_inventory,
    validate_decoded_size,
    validate_root_version,
    verify_backup_set,
)


@dataclass(frozen=True, slots=True)
class RewriteOptions:
    dry_run: bool = True
    allow_managed_source: bool = False
    pack_config: PackConfig = field(default_factory=PackConfig)
    strict_accounting: bool = True
    max_tree_depth: int = 256
    collect_removed_paths: bool = False
    removed_report_descendants: bool = False
    read_data: bool = True
    publish_mode: Literal["private", "group-readable"] = "private"
    jobs: int = DEFAULT_JOBS


@dataclass(frozen=True, slots=True)
class RemovedPath:
    """A removal root or requested descendant, aggregated across records of the same kind."""

    folder_uuid: str
    path: str
    rule: str
    is_dir: bool | None
    deleted_tombstone: bool | None
    max_item_size: int | None
    max_contained_files: int | None
    snapshots: int
    first_snapshot: int | float | None
    last_snapshot: int | float | None
    kind: str
    allowed_by: str | None = None
    bypassed_protected_paths: tuple[str, ...] = ()

    def to_json_object(self) -> JsonObject:
        return {
            "folder_uuid": self.folder_uuid,
            "path": self.path,
            "kind": self.kind,
            "allowed_by": self.allowed_by,
            "bypassed_protected_paths": list(self.bypassed_protected_paths),
            "rule": self.rule,
            "is_dir": self.is_dir,
            "deleted_tombstone": self.deleted_tombstone,
            "max_item_size": self.max_item_size,
            "max_contained_files": self.max_contained_files,
            "snapshots": self.snapshots,
            "first_snapshot": self.first_snapshot,
            "last_snapshot": self.last_snapshot,
        }


@dataclass(slots=True)
class _RemovedAgg:
    rule: str
    first: int | float
    last: int | float
    allowed_by: str | None
    size: int = 0
    files: int = 0
    snapshots: int = 0


@dataclass(frozen=True, slots=True)
class RewriteResult:
    manifest: PurgeManifest
    removed_paths: tuple[RemovedPath, ...]


@dataclass(frozen=True, slots=True)
class FolderSummary:
    folder_uuid: str
    local_path: str
    name: str
    total_records: int
    complete_records: int
    incomplete_records: int
    unsupported_records: int

    def to_json_object(self) -> JsonObject:
        return {
            "folder_uuid": self.folder_uuid,
            "local_path": self.local_path,
            "name": self.name,
            "total_records": self.total_records,
            "complete_records": self.complete_records,
            "incomplete_records": self.incomplete_records,
            "unsupported_records": self.unsupported_records,
        }


@dataclass(frozen=True, slots=True)
class BackupSetSummary:
    plan_uuid: str
    config: BackupConfig
    additional_unpacked_dirs: frozenset[str]
    folders: tuple[FolderSummary, ...]

    @property
    def total_records(self) -> int:
        return sum(folder.total_records for folder in self.folders)

    @property
    def complete_records(self) -> int:
        return sum(folder.complete_records for folder in self.folders)

    @property
    def incomplete_records(self) -> int:
        return sum(folder.incomplete_records for folder in self.folders)

    @property
    def unsupported_records(self) -> int:
        return sum(folder.unsupported_records for folder in self.folders)

    def to_json_object(self) -> JsonObject:
        extra: list[JsonValue] = []
        extra.extend(sorted(self.additional_unpacked_dirs))
        return {
            "plan_uuid": self.plan_uuid,
            "config": {
                "backup_name": self.config.backup_name,
                "computer_name": self.config.computer_name,
                "is_encrypted": self.config.is_encrypted,
                "blob_identifier_type": self.config.blob_identifier_type,
            },
            "additional_unpacked_dirs": extra,
            "folders": [folder.to_json_object() for folder in self.folders],
            "total_records": self.total_records,
            "complete_records": self.complete_records,
            "incomplete_records": self.incomplete_records,
            "unsupported_records": self.unsupported_records,
        }


def inspect_backup_set(
    source_root: Path,
    plan_uuid: str,
    password: str | None = None,
    *,
    allow_managed_source: bool = False,
) -> BackupSetSummary:
    inventory = read_inventory(
        source_root,
        plan_uuid,
        password,
        allow_managed_source=allow_managed_source,
        inspect_only=True,
    )
    folders = tuple(
        FolderSummary(
            folder.uuid,
            folder.meta.local_path,
            folder.meta.name,
            folder.total,
            folder.total - folder.incomplete,
            folder.incomplete,
            folder.unsupported,
        )
        for folder in inventory.folders
    )
    return BackupSetSummary(
        plan_uuid, inventory.config, inventory.additional_unpacked_dirs, folders
    )


@dataclass(slots=True)
class _Removals:
    files: int = 0
    dirs: int = 0
    deleted: int = 0
    hits: Counter[CompiledRule] = field(default_factory=Counter)
    sizes: Counter[CompiledRule] = field(default_factory=Counter)

    def record(self, rule: CompiledRule, node: Node) -> None:
        self.hits[rule] += 1
        if node.deleted:
            self.deleted += 1
            return
        self.sizes[rule] += node.item_size
        if node.is_tree:
            self.dirs += 1
        else:
            self.files += 1

    def merge(self, other: _Removals) -> None:
        self.files += other.files
        self.dirs += other.dirs
        self.deleted += other.deleted
        self.hits.update(other.hits)
        self.sizes.update(other.sizes)


# Only local accumulators receive record()/merge(); cached removals are read-only.
_NO_REMOVALS = _Removals()


@dataclass(frozen=True, slots=True)
class _Subtree:
    location: BlobLoc
    rewritten_totals: tuple[int, int] | None
    original_totals: tuple[int, int]
    removals: _Removals
    version: int
    # Only populated when a removal report was requested.
    removed_here: tuple[tuple[str, RemovedEntry], ...] = ()
    removed_below: tuple[_Subtree, ...] = ()


def _totals(tree: Tree) -> tuple[int, int]:
    size = count = 0
    for _, child in tree.children:
        if not child.deleted:
            size += child.item_size
            count += child.contained_files_count if child.is_tree else 1
    return require_uint(size), require_uint(count)


_RewriteKey: TypeAlias = tuple[PhysicalKey, int]


class _Rewriter:
    def __init__(self, blobs: BlobMigrator, rules: RuleSet, options: RewriteOptions) -> None:
        self.blobs = blobs
        self.pipeline = blobs.pipeline(options.jobs)
        self.parallel = options.jobs > 1 and options.read_data
        self.rules = rules
        self.options = options
        self.active: set[PhysicalKey] = set()
        self.paths = PathIds()
        self.cache: dict[_RewriteKey, _Subtree] = {}
        self.audit = RemovalAudit(
            blobs.reader,
            rules,
            kept_packs=blobs.kept,
            allow_removed=options.pack_config.max_unused_total is not None,
            descendants=options.removed_report_descendants,
            max_depth=options.max_tree_depth,
        )
        self.dropped: list[RemovedPath] = []
        self.conflicts: dict[tuple[str, str, str], ProtectionConflict] = {}
        self.authorizations: dict[str, Authorizations] = {}
        self.removals = _Removals()
        self.pending: dict[PathParts, bytes] = {}
        self.removed: dict[tuple[str, str, bool, bool, bool], _RemovedAgg] | None = (
            {} if options.collect_removed_paths or options.removed_report_descendants else None
        )
        self.current: tuple[str, int | float] = ("", 0)
        self.last_subtree: _Subtree | None = None

    def _aggregate(self, rule: str, root: RemovedEntry, *, dropped: bool = False) -> None:
        assert self.removed is not None
        folder, date = self.current
        pending = [root]
        while pending:
            entry = pending.pop()
            pending.extend(entry.children)
            dropped_root = entry is root and dropped
            key = (folder, entry.path, entry.is_dir, entry.deleted, dropped_root)
            agg = self.removed.get(key)
            if agg is None:
                agg = _RemovedAgg(rule, date, date, entry.allowed_by)
                self.removed[key] = agg
            agg.size = max(agg.size, entry.size)
            agg.files = max(agg.files, entry.files)
            agg.first = min(agg.first, date)
            agg.last = max(agg.last, date)
            # Child names are unique. Each record visits each absolute path exactly
            # once, even when a memoized subtree is replayed or dates coincide.
            agg.snapshots += 1

    def _note(self, subtree: _Subtree, *, recursive: bool) -> None:
        if self.removed is None:
            return
        pending = [subtree]
        while pending:
            item = pending.pop()
            for rule, entry in item.removed_here:
                self._aggregate(rule, entry)
            if recursive:
                pending.extend(item.removed_below)

    def removed_paths(self) -> tuple[RemovedPath, ...]:
        if self.removed is None:
            return ()
        entries = [
            RemovedPath(
                folder_uuid=folder,
                path=path,
                rule=agg.rule,
                is_dir=is_dir,
                deleted_tombstone=deleted,
                allowed_by=self.authorizations[folder].allowed.get(path, agg.allowed_by),
                kind="dropped_folder"
                if dropped_root
                else ("deleted_" if deleted else "live_") + ("dir" if is_dir else "file"),
                max_item_size=agg.size,
                max_contained_files=agg.files,
                snapshots=agg.snapshots,
                first_snapshot=agg.first,
                last_snapshot=agg.last,
            )
            for (folder, path, is_dir, deleted, dropped_root), agg in self.removed.items()
        ]
        entries.extend(self.dropped)
        reported = {(entry.folder_uuid, entry.path) for entry in entries}
        for folder, log in self.authorizations.items():
            for path, allowed in log.allowed.items():
                if (folder, path) not in reported:
                    entries.append(
                        RemovedPath(
                            folder,
                            path,
                            "protection override",
                            None,
                            None,
                            None,
                            None,
                            0,
                            None,
                            None,
                            "authorization",
                            allowed,
                        )
                    )
        return tuple(
            replace(
                entry,
                bypassed_protected_paths=tuple(
                    sorted(self.authorizations[entry.folder_uuid].bypassed.get(entry.path, ()))
                ),
            )
            for entry in sorted(entries, key=lambda e: (-(e.max_item_size or 0), e.path))
        )

    def node(self, node: Node, path: LogicalPath, removals: _Removals) -> Node:
        self.audit.retained(node)
        loc = node.tree_blob_loc
        size, count = node.item_size, node.contained_files_count
        if loc is not None:
            if len(path.relative) > self.options.max_tree_depth:
                raise ArqFormatError("Maximum tree depth exceeded")
            identity = self.blobs.reader.claim(loc)
            if identity in self.active:
                raise ArqFormatError("Cyclic source tree")
            key = (identity, self.paths.intern(path))
            cached = self.cache.get(key)
            if cached is None:
                self.active.add(identity)
                try:
                    source = decode_tree(self.blobs.reader.plaintext(loc))
                    cached = self.rewrite_tree(source, path, (size, count), loc)
                    self.cache[key] = cached
                finally:
                    self.active.remove(identity)
                # Retained children were noted by their own node() calls.
                self._note(cached, recursive=False)
            else:
                self.blobs.tree_rewrite_cache_hits += 1
                # Owners of a shared tree can carry different aggregate values.
                self.check_totals(cached.original_totals, (size, count))
                self._note(cached, recursive=True)
            if cached.rewritten_totals is not None:
                size, count = cached.rewritten_totals
                removals.merge(cached.removals)
            if cached.location.is_packed:
                loc = cached.location
            self.last_subtree = cached
            node = replace(node, tree_blob_loc=loc, item_size=size, contained_files_count=count)
        if not self.parallel:
            return self.finish_node(node)
        # Continue the walk in depth-first order. Only the containing tree
        # needs the final locations and decoded sizes, before encoding it.
        self.pipeline.submit_node(node)
        return node

    def finish_node(self, node: Node) -> Node:
        data = tuple(self.blobs.migrate_with_size(item) for item in node.data_blob_locs)
        if self.options.read_data:
            validate_decoded_size(node, sum(length for _, length in data))
        migrate = self.blobs.migrate
        return replace(
            node,
            data_blob_locs=tuple(item for item, _ in data),
            acl_blob_loc=migrate(node.acl_blob_loc) if node.acl_blob_loc else None,
            xattrs_blob_locs=tuple(migrate(item) for item in node.xattrs_blob_locs),
        )

    def check_totals(self, original: tuple[int, int], stored: tuple[int, int]) -> None:
        if self.options.strict_accounting and original != stored:
            raise ArqFormatError("Source directory aggregate mismatch")

    def rewrite_tree(
        self, source: Tree, path: LogicalPath, stored: tuple[int, int], source_loc: BlobLoc
    ) -> _Subtree:
        children: list[tuple[str, Node]] = []
        removals = _Removals()
        report = self.removed is not None
        removed_here: list[tuple[str, RemovedEntry]] = []
        removed_below: list[_Subtree] = []
        for child_path, child, rule in checked_children(source, path, self.rules):
            name = child_path.relative[-1]
            if rule is not None:
                try:
                    entry = self.audit.inspect(child, child_path, rule.raw_pattern)
                except ProtectionConflict as conflict:
                    # Keep the directory (the conservative outcome) and keep walking so
                    # one run reports every conflict; the run fails before publishing.
                    self.conflicts.setdefault(
                        (conflict.rule, conflict.root, conflict.protected), conflict
                    )
                    rule = None
                else:
                    removals.record(rule, child)
                    if report:
                        removed_here.append((rule.raw_pattern, entry))
            if rule is None:
                children.append((name, self.node(child, child_path, removals)))
                if report and child.tree_blob_loc is not None:
                    sub = self.last_subtree
                    if sub is not None and (sub.removed_here or sub.removed_below):
                        removed_below.append(sub)
        original = _totals(source)
        self.check_totals(original, stored)
        if self.parallel:
            self.pipeline.flush()
            for index, (name, child) in enumerate(children):
                children[index] = name, self.finish_node(child)
        tree = Tree(source.version, tuple(children))
        location = self.blobs.write_tree(source_loc, None if tree == source else encode_tree(tree))
        return _Subtree(
            location,
            _totals(tree) if removals.hits else None,
            original,
            removals if removals.hits else _NO_REMOVALS,
            source.version,
            tuple(removed_here),
            tuple(removed_below),
        )

    def folder(
        self,
        folder: FolderInventory,
        inventory: Inventory,
        warnings: set[str],
    ) -> FolderRewriteReport:
        # Memo hits do not replay authorizations into another folder's report.
        self.audit.memo.clear()
        self.cache.clear()
        self.audit.log = self.authorizations[folder.uuid] = Authorizations()
        removed = _Removals()
        dropped = self.rules.should_drop_folder(folder.uuid)
        extra = inventory.additional_unpacked_dirs
        before = after = error_count = rewritten = 0
        if dropped:
            allowed_by = self.audit.check_folder(
                LogicalPath.from_local_path(folder.meta.local_path), folder.unsupported
            )
            if self.removed is not None and (folder.unsupported or not folder.total):
                unknown = bool(folder.unsupported)
                self.dropped.append(
                    RemovedPath(
                        folder.uuid,
                        "<unknown>" if unknown else folder.meta.local_path,
                        "--drop-folder",
                        True,
                        False,
                        None,
                        None,
                        folder.unsupported,
                        None,
                        None,
                        "unsupported_dropped_records" if unknown else "dropped_folder",
                        None if unknown else allowed_by,
                    )
                )
        for parts, doc in folder.records.items():
            before += doc.node.item_size
            self.current = (folder.uuid, doc.creation_date)
            root = LogicalPath.from_local_path(doc.local_path)
            retained, discarded = filter_errors(
                doc.original,
                root,
                self.rules,
                warnings=warnings,
                dropped=dropped,
                log=self.audit.log,
                source=(self.blobs.reader, doc.node),
            )
            if dropped:
                entry = self.audit.inspect(doc.node, root, "--drop-folder")
                if self.removed is not None:
                    self._aggregate("--drop-folder", entry, dropped=True)
                continue
            node = self.node(doc.node, root, removed)
            if self.parallel:
                self.pipeline.flush()
                node = self.finish_node(node)
            assert self.last_subtree is not None
            validate_root_version(doc.node_tree_version, self.last_subtree.version)
            after += node.item_size
            obj = patch_backup_record_json(doc, node, extra_namespaces=extra)
            if "backupRecordErrors" in obj:
                error_count += discarded
                obj["backupRecordErrors"] = retained
                if "errorCount" in obj:
                    obj["errorCount"] = len(retained)
            encoded = encode_backup_record(obj, inventory.keyset, extra_namespaces=extra)
            if not self.options.dry_run:
                self.pending[parts] = encoded
            rewritten += 1
            if self.blobs.reader.progress is not None:
                self.blobs.reader.progress.record_done()
        self.removals.merge(removed)
        return FolderRewriteReport(
            folder_uuid=folder.uuid,
            local_path=folder.meta.local_path,
            dropped=dropped,
            records_discovered=folder.total,
            records_rewritten=rewritten,
            records_incomplete=folder.incomplete,
            files_removed=removed.files,
            dirs_removed=removed.dirs,
            deleted_nodes_removed=removed.deleted,
            errors_removed=error_count,
            logical_bytes_before=None if folder.unsupported else before,
            logical_bytes_after=after,
        )


def _preflight(inventory: Inventory, rules: RuleSet) -> None:
    if rules.drop_folder_uuids.difference(folder.uuid for folder in inventory.folders):
        raise ArqRuleError("Unknown drop-folder UUID")
    check_dropped_folder_metadata(inventory, rules.drop_folder_uuids)
    for folder in inventory.folders:
        if rules.should_drop_folder(folder.uuid):
            continue
        if rules.matches_root(LogicalPath.from_local_path(folder.meta.local_path).absolute):
            raise ArqRuleError("Rule matches a kept folder root; explicitly drop the folder")
        for doc in folder.records.values():
            root = LogicalPath.from_local_path(doc.local_path)
            if rules.matches_root(root.absolute):
                raise ArqRuleError("Rule matches a kept record root")


def rewrite_backup_set(
    source_root: Path,
    plan_uuid: str,
    rules: RuleSet,
    *,
    output_root: Path | None = None,
    password: str | None = None,
    options: RewriteOptions = RewriteOptions(),
    progress: ProgressCallback | None = None,
) -> PurgeManifest:
    return rewrite_backup_set_detailed(
        source_root,
        plan_uuid,
        rules,
        output_root=output_root,
        password=password,
        options=options,
        progress=progress,
    ).manifest


def rewrite_backup_set_detailed(
    source_root: Path,
    plan_uuid: str,
    rules: RuleSet,
    *,
    output_root: Path | None = None,
    password: str | None = None,
    options: RewriteOptions = RewriteOptions(),
    progress: ProgressCallback | None = None,
) -> RewriteResult:
    """Rewrite from a quiescent source or dedicated filesystem snapshot."""
    if not options.dry_run and not options.read_data:
        raise ArqSafetyError("--trees-only requires a dry-run; cannot combine with --apply")
    if options.publish_mode == "group-readable" and options.pack_config.copy_mode == "hardlink":
        raise ArqSafetyError("Cannot combine --group-readable with --copy-mode hardlink")
    options.pack_config.validate_source_access(allow_managed_source=options.allow_managed_source)
    if not options.dry_run:
        if output_root is None:
            raise ArqSafetyError("Apply requires a new output root")
        validate_source_and_output_roots(
            source_root, output_root, allow_managed_source=options.allow_managed_source
        )
        initial_stats = record_inventory_stats(
            source_root, plan_uuid, allow_managed_source=options.allow_managed_source
        )
    inventory = read_inventory(
        source_root,
        plan_uuid,
        password,
        allow_managed_source=options.allow_managed_source,
        dropped=rules.drop_folder_uuids,
    )
    error_warnings: set[str] = set()
    _preflight(inventory, rules)
    diagnostics = PackDiagnostics({})
    source_stored_bytes = 0
    for path, info in object_file_stats(
        source_root / plan_uuid,
        inventory.additional_unpacked_dirs,
        allow_managed_source=options.allow_managed_source,
    ):
        source_stored_bytes += info.st_size
        if path.relative_to(source_root).parts[1] in PACK_NAMESPACES:
            diagnostics.sizes["/" + path.relative_to(source_root).as_posix()] = info.st_size
    staging = None
    if not options.dry_run:
        assert output_root is not None
        staging = create_private_staging_dir(output_root)
    try:
        blobs = BlobMigrator(
            source_root,
            plan_uuid,
            inventory.config,
            inventory.keyset,
            staging_root=staging,
            read_data=options.read_data,
            pack_config=options.pack_config,
            additional_unpacked_dirs=inventory.additional_unpacked_dirs,
            allow_managed_source=options.allow_managed_source,
        )
        rewrite_io = PhaseIO()
        verify_io = PhaseIO()
        compare_io = PhaseIO()
        phase_io = {
            "rewrite": rewrite_io,
            "kept_pack_copy": blobs.copy_io,
            "verification": verify_io,
            "equivalence": compare_io,
        }
        if staging is not None:
            staged_directory(staging, (plan_uuid, "backupfolders"))
            for parts in inventory.history_dirs:
                staged_directory(staging, parts)
            for parts, raw in inventory.metadata.items():
                stage_bytes(staging, parts, raw)
                rewrite_io.bytes_written += len(raw)
            for folder in inventory.folders:
                if not rules.should_drop_folder(folder.uuid):
                    stage_bytes(
                        staging,
                        (plan_uuid, "backupfolders", folder.uuid, "backupfolder.json"),
                        folder.raw,
                    )
                    rewrite_io.bytes_written += len(folder.raw)
        try:
            if progress is not None:
                total = sum(
                    f.total for f in inventory.folders if not rules.should_drop_folder(f.uuid)
                )
                blobs.reader.progress = ProgressTracker(progress, "rewrite", total)
            blobs.kept = plan_packs(
                blobs.reader,
                inventory,
                rules,
                options.pack_config,
                options.max_tree_depth,
                diagnostics,
            )
            rewrite = _Rewriter(blobs, rules, options)
            with rewrite.pipeline:
                folders = tuple(
                    rewrite.folder(folder, inventory, error_warnings)
                    for folder in inventory.folders
                )
            if rewrite.conflicts:
                raise ProtectionConflicts(tuple(rewrite.conflicts.values()))
            rewrite.audit.check_accounting()
            blobs.finalize()
        except RecursionError as exc:
            raise ArqFormatError("Tree exceeds safe recursion depth") from exc
        finally:
            blobs.reader.close()
            blobs.abort()
        hits = tuple(
            RuleHitStat(rule.raw_pattern, rewrite.removals.hits[rule], rewrite.removals.sizes[rule])
            for rule in rules.rules
        )
        stats = replace(
            blobs.stats(),
            packs_with_removals=diagnostics.packs_with_removals,
            move_reason_counts=tuple(sorted(Counter(diagnostics.move_reasons.values()).items())),
            dead_fraction_histogram=tuple(diagnostics.histogram),
        )
        if not diagnostics.complete:
            blobs.warnings.add(
                "Source pack histogram incomplete (diagnostic only): "
                "some source pack references could not be accounted for."
            )
        if stats.kept_removed_bytes:
            blobs.warnings.add(
                f"Removed data retained as unreferenced bytes in reused packs "
                f"({stats.kept_removed_bytes:,} bytes). Omit --max-unused-total to prevent this."
            )
        packed = stats.migrated_packed_bytes + stats.output_tree_bytes + stats.kept_pack_bytes
        if (
            stats.max_unused_total is not None
            and stats.kept_dead_bytes * 100 > packed * stats.max_unused_total
        ):
            raise ArqSafetyError("Output exceeds total unused pack budget")
        reader = blobs.reader
        if stats.kept_dead_bytes:
            blobs.warnings.add(
                f"Unreferenced old data stays in reused packs ({stats.kept_dead_bytes:,} bytes). "
                "Use --max-unused-percent 0 to reclaim all unreferenced space."
            )
        warnings = tuple(sorted(blobs.warnings | error_warnings))
        removed_paths = rewrite.removed_paths()
        combined = Authorizations()
        for log in rewrite.authorizations.values():
            combined.merge(log)
        allowed_roots = tuple(sorted(combined.allowed))
        bypassed = tuple(sorted({path for paths in combined.bypassed.values() for path in paths}))
        pending = rewrite.pending
        rewrite_io.bytes_read = inventory.bytes_read + reader.bytes_read
        if staging is not None:
            rewrite_io.bytes_written += stats.migrated_packed_bytes + stats.output_tree_bytes
            if options.pack_config.copy_mode == "copy":
                rewrite_io.bytes_written += stats.migrated_unpacked_bytes
        proofs = blobs.proofs
        if staging is not None and proofs.keys() != blobs.kept.keys():
            raise ArqSafetyError("Incomplete kept pack proofs")
        dead_packs = {name: pack for name, pack in blobs.kept.items() if pack.dead}
        reader.claims.clear()
        reader.ranges.clear()
        del rewrite, blobs
        verification = None
        if staging is not None:
            for parts, raw in pending.items():
                stage_bytes(staging, parts, raw)
                rewrite_io.bytes_written += len(raw)
            pending.clear()
            if options.publish_mode == "group-readable":
                prepare_group_readable_staging(staging)
            for name, proof in proofs.items():
                proof.check_copy(reader, staging, name, phase_io["kept_pack_copy"])
            staged_stats = record_inventory_stats(
                staging, plan_uuid, allow_managed_source=False, include_objects=True
            )
            verification = verify_backup_set(
                staging,
                plan_uuid,
                password=password,
                rules=rules,
                progress=progress,
                strict_storage=True,
                max_unused_percent=options.pack_config.max_unused_percent,
                max_unused_total=options.pack_config.max_unused_total,
                jobs=options.jobs,
                _planned_packs=(reader, dead_packs),
                _proofs=proofs,
                _io=verify_io,
            )
            assert_verified(verification)
            for proof in proofs.values():
                proof.blobs.clear()  # Only file versions are needed past verification.
            if staged_stats != record_inventory_stats(
                staging, plan_uuid, allow_managed_source=False, include_objects=True
            ):
                raise ArqSafetyError("Staged output changed during verification")
            equivalence = compare_with_source(
                source_root,
                staging,
                plan_uuid,
                rules,
                password=password,
                allow_managed_source=options.allow_managed_source,
                progress=progress,
                kept_packs=dead_packs,
                allow_removed=stats.max_unused_total is not None,
            )
            compare_io.bytes_read = equivalence.bytes_read
            dead_packs.clear()
            verification = _with_equivalence(
                verification, equivalence.records_compared, equivalence.trees_compared
            )
        manifest = PurgeManifest(
            tool_version=__version__,
            mode="dry_run" if options.dry_run else "apply",
            plan_uuid=plan_uuid,
            config_fingerprint=hashlib.sha256(
                inventory.metadata[plan_uuid, "backupconfig.json"]
            ).hexdigest(),
            ruleset_fingerprint=rules.fingerprint,
            allow_protected_removal=rules.allowed_literals,
            bypassed_protected_paths=bypassed,
            allow_protected_removal_patterns=tuple(
                r.raw_pattern for r in rules.allowed_patterns.rules
            )
            if rules.allowed_patterns
            else (),
            allowed_removal_roots=allowed_roots,
            folders=folders,
            pack_migration=stats,
            phase_io=phase_io,
            source_stored_bytes=source_stored_bytes,
            source_referenced_bytes=reader.referenced_bytes,
            output_stored_bytes=packed + stats.migrated_unpacked_bytes,
            rule_hits=hits,
            verification=verification,
            warnings=warnings,
        )
        if staging is not None:
            assert output_root is not None
            if initial_stats != record_inventory_stats(
                source_root, plan_uuid, allow_managed_source=options.allow_managed_source
            ):
                raise ArqSafetyError("Source inventory changed during rewrite")
            reader.revalidate()
            current_stats = record_inventory_stats(
                staging, plan_uuid, allow_managed_source=False, include_objects=True
            )
            if staged_stats != current_stats:
                raise ArqSafetyError("Staged output changed before publication")
            check_proof_versions(reader, proofs, current_stats)
            publish_staging_dir(
                staging, output_root, group_readable=options.publish_mode == "group-readable"
            )
            staging = None
        return RewriteResult(manifest, removed_paths)
    finally:
        if staging is not None:
            cleanup_staging_dir(staging)


def _with_equivalence(report: VerificationReport, records: int, trees: int) -> VerificationReport:
    return VerificationReport(
        passed=report.passed,
        records_checked=report.records_checked,
        trees_checked=report.trees_checked,
        blobs_checked=report.blobs_checked,
        pack_files_checked=report.pack_files_checked,
        unpacked_files_checked=report.unpacked_files_checked,
        excluded_paths_found=report.excluded_paths_found,
        orphan_files_found=report.orphan_files_found,
        unreferenced_pack_bytes=report.unreferenced_pack_bytes,
        errors=report.errors,
        source_records_compared=records,
        source_trees_compared=trees,
    )
