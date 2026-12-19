"""Determine which source files can stay in place before assigning new locations."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING
from unicodedata import normalize

from .blobs import KeptPack, ObjectReader, PackConfig, PhysicalKey
from .errors import ArqFormatError, ArqSafetyError
from .format import decode_tree, require_str
from .model import BlobLoc, Node
from .rules import LogicalPath, PathIds, RuleSet
from .storage import PACK_NAMESPACES, validate_storage_rel_path

if TYPE_CHECKING:
    from .verify import Inventory


def storage_name_key(path: str) -> str:
    # A removed descriptor may use a different spelling on a case-insensitive volume.
    return normalize("NFD", path.casefold())


def removed_storage_key(reader: ObjectReader, loc: BlobLoc) -> str | None:
    """None means the descriptor cannot safely exclude a pack alias."""
    path = loc.relative_path
    if path is None:
        return None
    try:
        validate_storage_rel_path(
            path, reader.plan, namespaces=PACK_NAMESPACES if loc.is_packed else reader.unpacked_dirs
        )
    except ArqSafetyError:
        return None
    key = storage_name_key(path)
    if not loc.is_packed and key.endswith(".pack"):
        return None
    return key


def plan_packs(
    reader: ObjectReader,
    inventory: Inventory,
    rules: RuleSet,
    config: PackConfig,
    max_depth: int = 256,
) -> dict[str, KeptPack]:
    """Collect disjoint ranges and file dependencies, not decoded trees or file contents.

    A pack can contain both parents and children. Propagating invalidations through
    reverse edges to a fixed point handles cycles between packs and later snapshots.
    This pass inspects tree descriptors, not the contents of removed data blobs.
    """
    if any(folder.unsupported for folder in inventory.folders):
        # We cannot prove which packs were referenced by an opaque dropped record.
        return {}
    parents: dict[str, set[str]] = defaultdict(set)
    moved: set[str] = set()
    removed: set[str] = set()
    seen: set[tuple[PhysicalKey, int | None]] = set()
    paths = PathIds()
    limit = config.max_arq_restore_offset_or_length

    def visit(node: Node, path: LogicalPath, parent: str | None, dropping: bool) -> bool:
        tree = node.tree_blob_loc
        for loc in (*node.data_blob_locs, *node.xattrs_blob_locs, node.acl_blob_loc, tree):
            if loc is None:
                continue
            if dropping:
                removed_key = removed_storage_key(reader, loc)
                if removed_key is None:
                    return False
                if loc.is_packed:
                    removed.add(removed_key)
                continue
            if not loc.is_packed and loc is not tree:
                continue
            name = require_str(loc.relative_path)
            if loc.is_packed:
                if name not in reader.ranges:
                    reader.checked_length(loc)
                else:
                    reader.claim(loc)
                if max(loc.offset, loc.length) > limit:
                    moved.add(name)
            if parent is not None and parent != name:
                parents[name].add(parent)
        if tree is None:
            return True
        if len(path.relative) > max_depth:
            raise ArqFormatError("Maximum tree depth exceeded")
        key = (reader.claim(tree), None if dropping else paths.intern(path))
        if key in seen:
            return True
        seen.add(key)
        owner = key[0][0]
        for name, child in decode_tree(reader.plaintext(tree)).children:
            child_path = path.child(name)
            drop = (
                dropping
                or rules.match(child_path.absolute, child_path.relative, is_dir=child.is_tree)
                is not None
            )
            if drop:
                moved.add(owner)
            if not visit(child, child_path, owner, drop):
                return False
        return True

    for folder in inventory.folders:
        for doc in folder.records.values():
            if not visit(
                doc.node,
                LogicalPath.from_local_path(doc.local_path),
                None,
                rules.should_drop_folder(folder.uuid),
            ):
                # We cannot identify which packs an invalid removed path might alias.
                return {}
    reader.validate_ranges()
    candidates: dict[str, KeptPack] = {}
    for name, ranges in reader.ranges.items():
        size = reader.pack_version(name)[2]
        dead = size - sum(end - start for start, end in ranges)
        if ranges and ranges[-1][1] > size:
            raise ArqFormatError("Object outside file bounds")
        if (
            storage_name_key(name) in removed
            or not name.endswith(".pack")
            or name in reader.multilinked
            or dead * 100 > size * config.max_unused_percent
        ):
            moved.add(name)
        else:
            candidates[name] = KeptPack(size, dead, ranges)
    pending = list(moved)
    while pending:
        name = pending.pop()
        candidates.pop(name, None)
        for parent in parents.get(name, ()):
            if parent not in moved:
                moved.add(parent)
                pending.append(parent)
    return candidates
