"""Independent source-to-output equivalence check for a rewritten backup set.

Destination-only verification proves the output is internally consistent. This module
proves it is the *intended* subset of the source: every source path that no rule removes
is present in the output, in the same order, with identical metadata and identical data,
ACL and xattr blob identifiers; and the output contains nothing the source did not.
"""

from __future__ import annotations

import json
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass, field, replace
from pathlib import Path

from .blobs import KeptPack, ObjectReader, PhysicalKey
from .errors import ArqVerificationError
from .format import decode_tree, require_list, require_object
from .model import BlobLoc, JsonObject, Node
from .removals import RemovalAudit, checked_children
from .report import ProgressCallback, ProgressTracker
from .rules import LogicalPath, PathIds, RuleSet
from .verify import Inventory, filter_errors, read_inventory, validate_root_version


@dataclass(frozen=True, slots=True)
class EquivalenceResult:
    records_compared: int
    trees_compared: int
    bytes_read: int


def _content(loc: BlobLoc) -> tuple[str, bool, bool, int]:
    """Location fields that describe content rather than physical placement."""
    return (
        loc.blob_identifier,
        loc.is_large_pack,
        loc.stretch_encryption_key,
        loc.compression_type,
    )


def _metadata(node: Node) -> Node:
    return replace(
        node,
        tree_blob_loc=None,
        data_blob_locs=(),
        acl_blob_loc=None,
        xattrs_blob_locs=(),
        item_size=0,
        contained_files_count=0,
    )


def _where(path: LogicalPath) -> str:
    return "/" + "/".join(path.absolute)


@dataclass(slots=True)
class _Comparer:
    rules: RuleSet
    source: ObjectReader
    output: ObjectReader
    audit: RemovalAudit
    paths: PathIds = field(default_factory=PathIds)
    memo: dict[tuple[PhysicalKey, PhysicalKey, int], tuple[bool, int]] = field(default_factory=dict)

    def node(self, src: Node, out: Node, path: LogicalPath, declared: int | None = None) -> bool:
        """Return True if anything beneath this node was removed by a rule."""
        self.audit.retained(src, out)
        if _metadata(src) != _metadata(out):
            raise ArqVerificationError(f"Metadata differs at {_where(path)}")
        pairs = (
            (src.data_blob_locs, out.data_blob_locs),
            (src.xattrs_blob_locs, out.xattrs_blob_locs),
            (
                (src.acl_blob_loc,) if src.acl_blob_loc else (),
                (out.acl_blob_loc,) if out.acl_blob_loc else (),
            ),
        )
        for before, after in pairs:
            if [_content(loc) for loc in before] != [_content(loc) for loc in after]:
                raise ArqVerificationError(f"Blob references differ at {_where(path)}")
        if src.tree_blob_loc is None or out.tree_blob_loc is None:
            if src.tree_blob_loc is not out.tree_blob_loc:
                raise ArqVerificationError(f"Directory/file kind differs at {_where(path)}")
            if (src.item_size, src.contained_files_count) != (
                out.item_size,
                out.contained_files_count,
            ):
                raise ArqVerificationError(f"File size changed at {_where(path)}")
            return False
        if src.tree_blob_loc.stretch_encryption_key != out.tree_blob_loc.stretch_encryption_key:
            raise ArqVerificationError(f"Tree encryption flag changed at {_where(path)}")
        key = (
            self.source.claim(src.tree_blob_loc),
            self.output.claim(out.tree_blob_loc),
            self.paths.intern(path),
        )
        cached = self.memo.get(key)
        if cached is None:
            cached = self.tree(src.tree_blob_loc, out.tree_blob_loc, path)
            self.memo[key] = cached
            if self.source.progress is not None:
                self.source.progress.trees = len(self.memo)
        removed, version = cached
        validate_root_version(declared, version)
        if not removed and (src.item_size, src.contained_files_count) != (
            out.item_size,
            out.contained_files_count,
        ):
            raise ArqVerificationError(f"Unchanged directory totals differ at {_where(path)}")
        return removed

    def tree(self, src_loc: BlobLoc, out_loc: BlobLoc, path: LogicalPath) -> tuple[bool, int]:
        src = decode_tree(self.source.plaintext(src_loc))
        out = decode_tree(self.output.plaintext(out_loc))
        if src.version != out.version:
            raise ArqVerificationError(f"Tree version changed at {_where(path)}")
        expected: list[tuple[LogicalPath, Node]] = []
        removed = False
        for child_path, child, rule in checked_children(src, path, self.rules):
            if rule is not None:
                self.audit.inspect(child, child_path, rule.raw_pattern)
                removed = True
            else:
                expected.append((child_path, child))
        if [p.relative[-1] for p, _ in expected] != [name for name, _ in out.children]:
            raise ArqVerificationError(f"Retained entries differ at {_where(path)}")
        for (child_path, src_child), (_, out_child) in zip(expected, out.children, strict=True):
            removed |= self.node(src_child, out_child, child_path)
        return removed, src.version


def _record_metadata(
    record: JsonObject, *, removed: bool, rewritten_tree: BlobLoc | None = None
) -> str:
    obj = deepcopy(record)
    root = require_object(obj["node"])
    if removed:
        for name in ("itemSize", "containedFilesCount"):
            root.pop(name, None)
    tree = require_object(root["treeBlobLoc"])
    # Re-encoding descendant locations changes even a retained tree's digest. Both
    # digests were checked against their exact bytes during recursive comparison.
    if rewritten_tree is not None:
        tree["blobIdentifier"] = rewritten_tree.blob_identifier
    locations = [tree]
    if "aclBlobLoc" in root:
        locations.append(require_object(root["aclBlobLoc"]))
    for name in ("dataBlobLocs", "xattrsBlobLocs"):
        locations.extend(require_object(loc) for loc in require_list(root.get(name, [])))
    for loc in locations:
        for key in ("relativePath", "offset", "length", "isPacked", "isLargePack"):
            loc.pop(key, None)
    # Python equality conflates true, 1 and 1.0, even inside opaque metadata.
    return json.dumps(obj, sort_keys=True)


def compare_inventories(
    source: Inventory,
    output: Inventory,
    source_reader: ObjectReader,
    output_reader: ObjectReader,
    rules: RuleSet,
    *,
    kept_packs: dict[str, KeptPack] | None = None,
    allow_removed: bool = False,
) -> EquivalenceResult:
    if source.metadata != output.metadata:
        raise ArqVerificationError("Plan metadata or keyset changed")
    audit = RemovalAudit(source_reader, rules, kept_packs=kept_packs, allow_removed=allow_removed)
    comparer = _Comparer(rules, source_reader, output_reader, audit)
    remaining = {folder.uuid: folder for folder in output.folders}
    records = 0
    for folder in source.folders:
        out_folder = remaining.pop(folder.uuid, None)
        if rules.should_drop_folder(folder.uuid):
            audit.check_folder(
                LogicalPath.from_local_path(folder.meta.local_path), folder.unsupported
            )
            for doc in folder.records.values():
                root = LogicalPath.from_local_path(doc.local_path)
                filter_errors(
                    doc.original, root, rules, dropped=True, source=(source_reader, doc.node)
                )
                audit.inspect(doc.node, root, "--drop-folder")
            if out_folder is not None:
                raise ArqVerificationError("Dropped folder present in output")
            continue
        if out_folder is None or out_folder.raw != folder.raw:
            raise ArqVerificationError("Kept folder missing or its metadata changed")
        if set(out_folder.records) != set(folder.records):
            raise ArqVerificationError("Snapshot set differs for a kept folder")
        for parts, doc in folder.records.items():
            out_doc = out_folder.records[parts]
            root = LogicalPath.from_local_path(doc.local_path)
            retained, _ = filter_errors(doc.original, root, rules, source=(source_reader, doc.node))
            expected = doc.original.copy()
            if "backupRecordErrors" in expected:
                expected["backupRecordErrors"] = retained
            if "errorCount" in expected:
                expected["errorCount"] = len(retained)
            removed = comparer.node(doc.node, out_doc.node, root, doc.node_tree_version)
            if _record_metadata(
                expected, removed=removed, rewritten_tree=out_doc.node.tree_blob_loc
            ) != _record_metadata(out_doc.original, removed=removed):
                raise ArqVerificationError("Snapshot record metadata changed")
            records += 1
            if source_reader.progress is not None:
                source_reader.progress.record_done()
    if remaining:
        raise ArqVerificationError("Output contains folders absent from the source")
    audit.check_accounting()
    source_reader.validate_ranges()
    output_reader.validate_ranges()
    return EquivalenceResult(
        records,
        len(comparer.memo),
        source.bytes_read + output.bytes_read + source_reader.bytes_read + output_reader.bytes_read,
    )


def compare_with_source(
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
    """Compare metadata and trees; run destination verification separately for data bytes."""
    source = read_inventory(
        source_root,
        plan_uuid,
        password,
        allow_managed_source=allow_managed_source,
        dropped=rules.drop_folder_uuids,
    )
    output = read_inventory(target_root, plan_uuid, password)
    with (
        closing(
            ObjectReader(
                source_root,
                plan_uuid,
                source.config,
                source.keyset,
                additional_unpacked_dirs=source.additional_unpacked_dirs,
                allow_managed_source=allow_managed_source,
            )
        ) as source_reader,
        closing(
            ObjectReader(
                target_root,
                plan_uuid,
                output.config,
                output.keyset,
                additional_unpacked_dirs=output.additional_unpacked_dirs,
            )
        ) as output_reader,
    ):
        if progress is not None:
            total = sum(f.total for f in output.folders)
            source_reader.progress = output_reader.progress = ProgressTracker(
                progress, "compare", total
            )
        return compare_inventories(
            source,
            output,
            source_reader,
            output_reader,
            rules,
            kept_packs=kept_packs,
            allow_removed=allow_removed,
        )
