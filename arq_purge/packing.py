"""Determine which source files can stay in place before assigning new locations."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from fractions import Fraction
from typing import TYPE_CHECKING
from unicodedata import normalize

from .blobs import KeptPack, ObjectReader, PackConfig, PhysicalKey
from .errors import ArqFormatError, ArqSafetyError
from .format import decode_tree, require_str
from .model import BlobLoc, Node
from .report import PackBucket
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


@dataclass(slots=True)
class PackDiagnostics:
    sizes: dict[str, int]
    packs_with_removals: int = 0
    histogram: list[PackBucket] = field(default_factory=list)
    complete: bool = False
    move_reasons: dict[str, str] = field(default_factory=dict)

    def collect(self, packs: dict[str, KeptPack], removed: dict[str, set[BlobLoc]]) -> None:
        counts: Counter[int] = Counter()
        stored: Counter[int] = Counter()
        unused: Counter[int] = Counter()
        self.packs_with_removals = len({storage_name_key(name) for name in removed})
        self.complete = True
        for name in packs.keys() | removed.keys():
            if name in packs:
                size, dead = packs[name].size, packs[name].dead
            elif name in self.sizes:
                size = dead = self.sizes[name]
            else:
                self.complete = False
                continue
            upper = next(n for n in (0, 1, 5, 10, 25, 50, 75, 100) if dead * 100 <= size * n)
            counts[upper] += 1
            stored[upper] += size
            unused[upper] += dead
        self.histogram = [PackBucket(n, counts[n], stored[n], unused[n]) for n in sorted(counts)]


def removed_bytes(name: str, pack: KeptPack, removed: set[BlobLoc]) -> int:
    """Count unique removed-only stored bytes; no partial overlaps are safe."""
    total = previous_end = 0
    for loc in sorted(removed, key=lambda item: item.offset):
        start, end = loc.offset, loc.offset + loc.length
        if (
            loc.relative_path != name
            or not loc.is_packed
            or not 0 < loc.length <= 1_000_000_000
            or not previous_end <= start <= 1_000_000_000
            or end > pack.size
        ):
            raise ArqSafetyError("Invalid or overlapping removed pack range")
        previous_end = end
        index = bisect_left(pack.ranges, (start, start))
        if loc in pack.shared:
            if index == len(pack.ranges) or pack.ranges[index] != (start, end):
                raise ArqSafetyError("Shared object outside live ranges")
        elif (index and pack.ranges[index - 1][1] > start) or (
            index < len(pack.ranges) and pack.ranges[index][0] < end
        ):
            raise ArqSafetyError("Removed object overlaps live pack range")
        else:
            total += loc.length
    return total


def _aliased_packs(reader: ObjectReader) -> set[str]:
    """Require exactly one in-plan object name for each multiply linked pack."""
    if not reader.multilinked:
        return set()
    from .verify import object_file_stats

    # Snapshot copies can share inodes outside this plan. Check every object here,
    # including removed-only and unpacked files that the reader never opens.
    identities = {name: reader.pack_version(name)[:2] for name in reader.multilinked}
    counts = dict.fromkeys(identities.values(), 0)
    matched: set[str] = set()
    for path, info in object_file_stats(
        reader.root / reader.plan, reader.unpacked_dirs, allow_managed_source=reader.allow_managed
    ):
        identity = (info.st_dev, info.st_ino)
        if identity in counts:
            counts[identity] += 1
            name = "/" + path.relative_to(reader.root).as_posix()
            if identities.get(name) == identity:
                matched.add(name)
    return {name for name, key in identities.items() if name not in matched or counts[key] != 1}


def plan_packs(
    reader: ObjectReader,
    inventory: Inventory,
    rules: RuleSet,
    config: PackConfig,
    max_depth: int = 256,
    diagnostics: PackDiagnostics | None = None,
) -> dict[str, KeptPack]:
    """Collect disjoint ranges and file dependencies, not decoded trees or file contents.

    A pack can contain both parents and children. Propagating invalidations through
    reverse edges to a fixed point handles cycles between packs and later snapshots.
    This pass inspects tree descriptors, not the contents of removed data blobs.
    """
    if any(folder.unsupported for folder in inventory.folders):
        # We cannot prove which packs were referenced by an opaque dropped record.
        if diagnostics is not None:
            diagnostics.move_reasons = dict.fromkeys(diagnostics.sizes, "unsupported_record")
        return {}
    parents: dict[str, set[str]] = defaultdict(set)
    moved: dict[str, str] = {}
    removed: dict[str, set[BlobLoc]] = defaultdict(set)
    live_packs: set[str] = set()
    removed_trees: dict[str, set[tuple[int, int]]] = defaultdict(set)
    trees: set[PhysicalKey] = set()
    seen: set[tuple[PhysicalKey, int | None]] = set()
    paths = PathIds()
    limit = config.max_arq_restore_offset_or_length

    def visit(node: Node, path: LogicalPath, parent: str | None, dropping: bool) -> bool:
        tree = node.tree_blob_loc
        for loc in (*node.data_blob_locs, *node.xattrs_blob_locs, node.acl_blob_loc, tree):
            if loc is None:
                continue
            if dropping:
                if removed_storage_key(reader, loc) is None:
                    return False
                if loc.is_packed:
                    name = require_str(loc.relative_path)
                    # Even with the budget off, record the pack name for stats and alias checks.
                    items = removed[name]
                    if config.max_unused_total is not None:
                        items.add(loc)
                    if loc is tree and (name, loc.offset, loc.length) not in reader.claims:
                        removed_trees[name].add((loc.offset, loc.offset + loc.length))
                continue
            if not loc.is_packed and loc is not tree:
                continue
            name = require_str(loc.relative_path)
            if loc.is_packed:
                if name not in reader.ranges:
                    reader.checked_length(loc)
                identity = reader.claim(loc)
                live_packs.add(name)
                if name in removed_trees:
                    removed_trees[name].discard((loc.offset, loc.offset + loc.length))
                if loc is tree and config.max_unused_total is not None:
                    trees.add(identity)
                if max(loc.offset, loc.length) > limit:
                    moved[name] = "restore_limit"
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
            if drop and not dropping:
                moved.setdefault(owner, "tree_changed")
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
                if diagnostics is not None:
                    diagnostics.move_reasons = dict.fromkeys(
                        diagnostics.sizes, "invalid_removed_path"
                    )
                return {}
    reader.validate_ranges()
    aliases: dict[str, set[str]] = defaultdict(set)
    for name in removed:
        aliases[storage_name_key(name)].add(name)
    for name in reader.ranges:
        key_name = storage_name_key(name)
        if key_name in aliases:
            aliases[key_name].add(name)
    aliased = _aliased_packs(reader)
    candidates: dict[str, KeptPack] = {}
    tree_bytes: Counter[str] = Counter()
    for key in trees:
        tree_bytes[key[0]] += reader.claims[key].length
    live_bytes = 0
    for name, claims in reader.ranges.items():
        size = reader.pack_version(name)[2]
        if claims and claims[-1][1] > size:
            raise ArqFormatError("Object outside file bounds")
        # Reading a removed directory also claims its tree. Do not count that
        # range as live unless another retained owner actually uses it.
        dropped = removed_trees.get(name)
        ranges = [r for r in claims if r not in dropped] if dropped else claims
        used = sum(end - start for start, end in ranges)
        dead = size - used
        live_bytes += used
        pack = KeptPack(size, dead, ranges)
        touched = aliases.get(storage_name_key(name))
        if name not in live_packs:
            moved[name] = "removed_only"
        elif not name.endswith(".pack"):
            moved[name] = "unsupported_name"
        elif name in aliased:
            moved[name] = "inode_alias"
        elif touched and touched != {name}:
            moved[name] = "alias"
        elif dead * 100 > size * config.max_unused_percent:
            moved[name] = "over_threshold"
        elif touched and config.max_unused_total is None:
            moved[name] = "touched_by_removal"
        elif touched:
            shared = frozenset(
                loc
                for loc in removed[name]
                if (not dropped or (loc.offset, loc.offset + loc.length) not in dropped)
                and reader.claims.get((name, loc.offset, loc.length)) == loc
            )
            pack = KeptPack(size, dead, ranges, shared=shared)
            try:
                count = removed_bytes(name, pack, removed[name])
            except ArqSafetyError:
                moved[name] = "unsafe_removed_range"
            else:
                pack = KeptPack(size, dead, ranges, count, shared)
        candidates[name] = pack
    if diagnostics is not None:
        diagnostics.collect(candidates, removed)

    unused = sum(pack.dead for pack in candidates.values())

    def invalidate(pending: list[str]) -> None:
        nonlocal unused, live_bytes
        while pending:
            name = pending.pop()
            discarded = candidates.pop(name, None)
            if discarded is not None:
                unused -= discarded.dead
                # Rewritten trees can shrink or deduplicate. Only count unchanged
                # trees and packed data, ACLs and xattrs toward the live floor.
                live_bytes -= tree_bytes[name]
            for parent in parents.get(name, ()):
                if parent not in moved:
                    moved[parent] = "dependency"
                    pending.append(parent)

    invalidate(list(moved))
    budget = config.max_unused_total
    if budget is not None:
        worst = sorted(
            (-Fraction(p.dead, p.size), name) for name, p in candidates.items() if p.dead
        )
        for _, name in worst:
            if unused * 100 <= (live_bytes + unused) * budget:
                break
            if name not in moved:
                moved[name] = "budget"
                invalidate([name])
    if diagnostics is not None:
        # Report only pack files, not standalone tree owners in the dependency graph.
        diagnostics.move_reasons = {name: moved[name] for name in reader.ranges if name in moved}
        for name in removed.keys() - reader.ranges.keys():
            if name in diagnostics.sizes:
                diagnostics.move_reasons[name] = "removed_only"
    return candidates
