"""Validate source removals during both rewrite and independent comparison."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import TypeAlias

from .blobs import KeptPack, ObjectReader, PhysicalKey
from .errors import ArqFormatError, ArqSafetyError
from .format import decode_tree
from .model import BlobLoc, Node, PathParts, Tree
from .packing import removed_bytes, removed_storage_key, storage_name_key
from .rules import CompiledRule, LogicalPath, PathIds, RuleSet, component_key


def _where(path: LogicalPath) -> str:
    return "/" + "/".join(path.absolute)


def checked_children(
    tree: Tree, path: LogicalPath, rules: RuleSet, *, removing_all: bool = False
) -> list[tuple[LogicalPath, Node, CompiledRule | None]]:
    children: list[tuple[LogicalPath, Node, CompiledRule | None]] = []
    seen: dict[str, str] = {}
    collisions: dict[str, str] = {}
    for name, _ in tree.children:
        key = component_key(name, case_sensitive=rules.case_sensitive)
        previous = seen.setdefault(key, name)
        if previous != name:
            collisions[previous] = name
            collisions[name] = previous
    for name, child in tree.children:
        logical = path.child(name, ambiguous=name in collisions)
        rule = (
            None
            if removing_all
            else rules.match(logical.absolute, logical.relative, is_dir=child.is_tree)
        )
        if logical.ambiguous and (
            removing_all or rule or rules.authorization(logical, is_dir=child.is_tree)
        ):
            other = f", {collisions[name]!r}" if name in collisions else ""
            raise ArqSafetyError(f"Sibling name collision at {_where(path)}: {name!r}{other}")
        children.append((logical, child, rule))
    return children


@dataclass(slots=True)
class Authorizations:
    allowed: dict[str, str] = field(default_factory=dict)
    bypassed: dict[str, set[str]] = field(default_factory=dict)

    def merge(self, other: Authorizations) -> None:
        self.allowed.update(other.allowed)
        for root, paths in other.bypassed.items():
            self.bypassed.setdefault(root, set()).update(paths)


_Coverage: TypeAlias = frozenset[tuple[CompiledRule, PathParts]]


class ProtectionConflict(ArqSafetyError):
    """A missing acknowledgement, not a storage or traversal failure."""

    def __init__(self, rule: str, root: str, protected: str, authorize: str) -> None:
        super().__init__(
            f"Rule {rule!r}, removal root {root!r} "
            f"conflicts with protected path {protected!r}; authorize {authorize!r}"
        )
        self.rule = rule
        self.root = root
        self.protected = protected
        self.authorize = authorize


class ProtectionConflicts(ArqSafetyError):
    """Every protection conflict found in one traversal; nothing was published."""

    def __init__(self, conflicts: tuple[ProtectionConflict, ...]) -> None:
        shown = "\n".join(f"  {c}" for c in conflicts[:20])
        more = f"\n  ... {len(conflicts) - 20} more" if len(conflicts) > 20 else ""
        super().__init__(
            f"{len(conflicts)} protection conflict(s); the conflicting directories were kept "
            f"and nothing was published:\n{shown}{more}"
        )
        self.conflicts = conflicts


@dataclass(slots=True)
class ProtectionCheck:
    rules: RuleSet
    root: LogicalPath
    rule: str
    root_is_dir: bool | None
    log: Authorizations

    def _authorize(self, path: LogicalPath, is_dir: bool | None, protected: str) -> None:
        allowed = self.rules.authorization(path, is_dir=is_dir)
        if not allowed:
            raise ProtectionConflict(self.rule, _where(self.root), protected, _where(path))
        self.log.allowed[_where(path)] = allowed
        self.log.bypassed.setdefault(_where(self.root), set()).add(protected)

    def _matches(
        self, path: LogicalPath, is_dir: bool | None, parent: _Coverage, possible_descendants: bool
    ) -> _Coverage:
        protected = self.rules.protected
        if not protected:
            return frozenset()
        matches = protected.matching_rules(
            path, is_dir=is_dir, possible_descendants=possible_descendants
        )
        # Only a trailing ** extends the same match to a child. A fresh basename
        # or suffix match is independent, even in adjacent directories.
        continuing = {rule: root for rule, root in parent if rule.components[-1] == "**"}
        return frozenset((rule, continuing.get(rule, path.absolute)) for rule in matches)

    def check_root(self, *, possible_descendants: bool = False) -> _Coverage:
        covered: _Coverage = frozenset()
        if self.rules.protected:
            absolute = self.root.absolute
            for depth in range(len(absolute) + 1):
                prefix = LogicalPath(absolute[:depth], ())
                at_root = depth == len(absolute)
                matches = self._matches(
                    prefix,
                    self.root_is_dir if at_root else True,
                    covered,
                    at_root and possible_descendants,
                )
                if matches - covered:
                    self._authorize(self.root, self.root_is_dir, _where(prefix))
                covered = matches
        return covered

    def check_path(
        self, absolute: PathParts, is_dir: bool | None, *, possible_descendants: bool
    ) -> _Coverage:
        prefix = self.root
        covered = self.check_root(
            possible_descendants=possible_descendants and prefix.absolute == absolute
        )
        for part in absolute[len(prefix.absolute) :]:
            prefix = prefix.child(part)
            last = prefix.absolute == absolute
            covered = self.check_child(
                prefix,
                is_dir if last else True,
                covered,
                possible_descendants=possible_descendants and last,
            )
        return covered

    def check_child(
        self,
        path: LogicalPath,
        is_dir: bool | None,
        covered: _Coverage,
        *,
        possible_descendants: bool = False,
    ) -> _Coverage:
        matches = self._matches(path, is_dir, covered, possible_descendants)
        if matches - covered:
            self._authorize(self.root, self.root_is_dir, _where(path))
            self._authorize(path, is_dir, _where(path))
        return matches


@dataclass(frozen=True, slots=True)
class RemovedEntry:
    path: str
    is_dir: bool
    deleted: bool
    size: int
    files: int
    children: tuple[RemovedEntry, ...]
    allowed_by: str | None = None

    @classmethod
    def from_node(
        cls,
        node: Node,
        path: LogicalPath,
        children: tuple[RemovedEntry, ...],
        allowed_by: str | None = None,
    ) -> RemovedEntry:
        return cls(
            _where(path),
            node.is_tree,
            node.deleted,
            node.item_size,
            node.contained_files_count if node.is_tree else 1,
            children,
            allowed_by,
        )


def _locations(node: Node) -> tuple[BlobLoc | None, ...]:
    return (*node.data_blob_locs, *node.xattrs_blob_locs, node.acl_blob_loc, node.tree_blob_loc)


class RemovalAudit:
    def __init__(
        self,
        reader: ObjectReader,
        rules: RuleSet,
        *,
        kept_packs: dict[str, KeptPack] | None = None,
        allow_removed: bool = False,
        descendants: bool = False,
        max_depth: int = 256,
    ) -> None:
        self.reader = reader
        self.rules = rules
        self.kept_packs = kept_packs or {}
        self.kept_names = {storage_name_key(name) for name in self.kept_packs}
        self.allow_removed = allow_removed
        self.removed: dict[str, set[BlobLoc]] = defaultdict(set)
        self.unproven = {loc for pack in self.kept_packs.values() for loc in pack.shared}
        self.descendants = descendants
        self.max_depth = max_depth
        self.paths = PathIds()
        self.active: set[PhysicalKey] = set()
        self.memo: dict[tuple[PhysicalKey, int, int, _Coverage], tuple[RemovedEntry, ...]] = {}
        self.log = Authorizations()

    def retained(self, node: Node, output: Node | None = None) -> None:
        if not self.unproven:
            return
        source = _locations(node)
        target = source if output is None else _locations(output)
        for loc, other in zip(source, target, strict=False):
            if loc is not None and loc == other:
                self.unproven.discard(loc)

    def check_accounting(self) -> None:
        if self.unproven:
            raise ArqSafetyError("Missing retained owner of a shared object")
        for name, pack in self.kept_packs.items():
            items = self.removed.get(name, set())
            if (
                not pack.shared.issubset(items)
                or removed_bytes(name, pack, items) != pack.removed_bytes
            ):
                raise ArqSafetyError("Kept removed byte accounting mismatch")

    def check_folder(self, path: LogicalPath, unsupported: int) -> str | None:
        if unsupported and self.kept_packs:
            raise ArqSafetyError("Cannot rule out kept packs in unsupported dropped records")
        if unsupported and self.rules.protected:
            raise ArqSafetyError(
                f"Cannot check protected paths in unsupported dropped records at {_where(path)}"
            )
        if unsupported and self.descendants:
            raise ArqFormatError("Cannot list descendants of unsupported dropped records")
        ProtectionCheck(self.rules, path, "--drop-folder", True, self.log).check_root()
        return self.log.allowed.get(_where(path))

    def inspect(self, node: Node, path: LogicalPath, rule: str) -> RemovedEntry:
        check = ProtectionCheck(self.rules, path, rule, node.is_tree, self.log)
        children = self._children(node, path, check, check.check_root())
        return RemovedEntry.from_node(node, path, children, self.log.allowed.get(_where(path)))

    def check_error_descendants(
        self, node: Node, absolute: PathParts, check: ProtectionCheck
    ) -> None:
        # Start from actual matches, not speculative anchored descendants. Use
        # the error's raw prefix even when the stored directory has an alias.
        covered = check.check_path(absolute, True, possible_descendants=False)
        self._children(node, LogicalPath(absolute, ()), check, covered)

    def _children(
        self,
        node: Node,
        path: LogicalPath,
        check: ProtectionCheck,
        covered: _Coverage,
    ) -> tuple[RemovedEntry, ...]:
        if self.kept_packs:
            # Check each removed owner, including files and memoized directories.
            for item in _locations(node):
                if item is None:
                    continue
                key_name = removed_storage_key(self.reader, item)
                if key_name is not None and key_name not in self.kept_names:
                    continue
                name = item.relative_path
                if (
                    key_name is None
                    or not self.allow_removed
                    or name is None
                    or name not in self.kept_packs
                ):
                    raise ArqSafetyError("Removed object may reference a kept pack")
                self.removed[name].add(item)
        loc = node.tree_blob_loc
        if loc is None:
            return ()
        if len(path.relative) > self.max_depth:
            raise ArqFormatError("Maximum tree depth exceeded")
        identity = self.reader.claim(loc)
        if identity in self.active:
            raise ArqFormatError("Cyclic source tree")
        # An authorized ancestor in one snapshot must not exempt a different
        # removal root containing this same tree in another snapshot.
        key = (identity, self.paths.intern(path), self.paths.intern(check.root), covered)
        if key in self.memo:
            return self.memo[key]
        self.active.add(identity)
        try:
            tree = decode_tree(self.reader.plaintext(loc))
            entries: list[RemovedEntry] = []
            for child_path, child, _ in checked_children(tree, path, self.rules, removing_all=True):
                resolved = check.check_child(child_path, child.is_tree, covered)
                children = self._children(child, child_path, check, resolved)
                if self.descendants:
                    entries.append(
                        RemovedEntry.from_node(
                            child, child_path, children, self.log.allowed.get(_where(child_path))
                        )
                    )
            self.memo[key] = tuple(entries)
            return self.memo[key]
        finally:
            self.active.remove(identity)
