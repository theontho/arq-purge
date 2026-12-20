"""Read-only inventory and destination-only verification of an Arq backup set."""

from __future__ import annotations

import logging
import os
import stat
from collections import Counter
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from .blobs import (
    DEFAULT_JOBS,
    BlobPipeline,
    KeptPack,
    KeptPackProof,
    ObjectReader,
    PackConfig,
    PhysicalKey,
)
from .crypto import Arq7KeySet
from .errors import (
    ArqFormatError,
    ArqInvalidPasswordError,
    ArqPurgeError,
    ArqSafetyError,
    ArqUnsupportedRecordError,
    ArqVerificationError,
)
from .format import (
    decode_backup_config,
    decode_backup_folder,
    decode_metadata_json,
    decode_record_object,
    decode_tree,
    parse_backup_record_json,
    parse_json_strict,
    require_bool,
    require_list,
    require_object,
    require_str,
    require_uint,
)
from .model import (
    BackupConfig,
    BackupFolderMeta,
    BackupRecordDoc,
    BlobLoc,
    JsonObject,
    JsonValue,
    Node,
    PathParts,
)
from .packing import plan_packs
from .removals import Authorizations, ProtectionCheck, ProtectionConflict, RemovalAudit
from .report import PhaseIO, ProgressCallback, ProgressTracker, VerificationReport
from .rules import LogicalPath, PathIds, RuleSet, component_key, parse_posix_parts, same_components
from .storage import (
    BLOB_NAMESPACES,
    IGNORED_ENTRIES,
    PACK_NAMESPACES,
    check_distinct_roots_and_live_inventory,
    file_version,
    list_directory,
    open_regular_file,
    record_inventory_stats,
    regular_file_stats,
    validate_component,
)


@dataclass(frozen=True, slots=True)
class FolderInventory:
    uuid: str
    meta: BackupFolderMeta
    raw: bytes = field(repr=False)
    records: dict[PathParts, BackupRecordDoc] = field(repr=False)
    total: int
    incomplete: int
    unsupported: int


@dataclass(frozen=True, slots=True)
class Inventory:
    config: BackupConfig
    keyset: Arq7KeySet | None = field(repr=False)
    additional_unpacked_dirs: frozenset[str]
    metadata: dict[PathParts, bytes] = field(repr=False)
    history_dirs: tuple[PathParts, ...]
    folders: tuple[FolderInventory, ...]
    bytes_read: int


_PLAN_FILES = frozenset(
    {"backupconfig.json", "backupfolders.json", "backupplan.json", "encryptedkeyset.dat"}
)
_PLAN_DIRS = frozenset({"backupfolders", "keyset_history", "temp"})


def _reject_unknown(parent: Path, names: list[str], allowed: frozenset[str]) -> None:
    for name in names:
        if name not in allowed:
            raise ArqUnsupportedRecordError(f"Unsupported entry in {parent.name!r}: {name!r}")


def _plan_entries(plan: Path, extra: frozenset[str], managed: bool) -> tuple[list[str], list[str]]:
    dirs, files = list_directory(plan, allow_managed_source=managed)
    _reject_unknown(plan, dirs, _PLAN_DIRS | BLOB_NAMESPACES | extra)
    _reject_unknown(plan, files, _PLAN_FILES)
    return dirs, files


def object_file_stats(
    plan: Path, extra: frozenset[str], *, allow_managed_source: bool
) -> Iterator[tuple[Path, os.stat_result]]:
    dirs, _ = _plan_entries(plan, extra, allow_managed_source)
    for name in dirs:
        if name in BLOB_NAMESPACES or name in extra:
            yield from regular_file_stats(plan / name, allow_managed_source=allow_managed_source)


def _record_paths(base: Path, *, managed: bool) -> Iterator[Path]:
    buckets, loose = list_directory(base, allow_managed_source=managed)
    _reject_unknown(base, loose, frozenset())
    for name in buckets:
        bucket = base / name
        nested, records = list_directory(bucket, allow_managed_source=managed)
        _reject_unknown(bucket, nested, frozenset())
        for record in records:
            if not record.endswith(".backuprecord"):
                raise ArqUnsupportedRecordError(f"Unsupported backup record entry: {record!r}")
            yield bucket / record


def _additional_dirs(raw: bytes) -> frozenset[str]:
    obj = require_object(parse_json_strict(raw))
    names: set[str] = set()
    reserved = PACK_NAMESPACES | _PLAN_DIRS | _PLAN_FILES | {s.casefold() for s in IGNORED_ENTRIES}
    for value in require_list(
        obj.get("additionalUnpackedBlobDirs", []), "additionalUnpackedBlobDirs"
    ):
        name = require_str(value)
        validate_component(name)
        if name.casefold() in reserved:
            raise ArqFormatError("Reserved unpacked namespace")
        names.add(name)
    return frozenset(names)


def read_inventory(
    root: Path,
    plan_uuid: str,
    password: str | None,
    *,
    allow_managed_source: bool = False,
    inspect_only: bool = False,
    dropped: frozenset[str] = frozenset(),
) -> Inventory:
    validate_component(plan_uuid)
    plan = root / plan_uuid

    bytes_read = 0

    def read(path: Path) -> bytes:
        nonlocal bytes_read
        with open_regular_file(path, allow_managed_source=allow_managed_source) as stream:
            data = stream.read()
            bytes_read += len(data)
            return data

    raw = read(plan / "backupconfig.json")
    config = decode_backup_config(raw)
    extra = _additional_dirs(raw)
    metadata: dict[PathParts, bytes] = {(plan_uuid, "backupconfig.json"): raw}
    keyset = None
    if config.is_encrypted:
        if password is None:
            raise ArqInvalidPasswordError("Encrypted set requires a password")
        encrypted = read(plan / "encryptedkeyset.dat")
        keyset = Arq7KeySet.from_encrypted_bytes(encrypted, password)
        metadata[plan_uuid, "encryptedkeyset.dat"] = encrypted
    dirs, files = _plan_entries(plan, extra, allow_managed_source)
    for name in ("backupfolders.json", "backupplan.json", "encryptedkeyset.dat"):
        if name in files and (plan_uuid, name) not in metadata:
            metadata[plan_uuid, name] = read(plan / name)
            if name in ("backupplan.json", "backupfolders.json"):
                decode_metadata_json(
                    metadata[plan_uuid, name], keyset, allow_plaintext=name == "backupfolders.json"
                )
    history_dirs: list[PathParts] = []
    if "keyset_history" in dirs:
        pending = [plan / "keyset_history"]
        while pending:
            current = pending.pop()
            parts = current.relative_to(root).parts
            history_dirs.append(parts)
            subdirs, names = list_directory(current, allow_managed_source=allow_managed_source)
            pending.extend(current / name for name in subdirs)
            for name in names:
                metadata[(*parts, name)] = read(current / name)
    base = plan / "backupfolders"
    folder_ids, loose = list_directory(base, allow_managed_source=allow_managed_source)
    _reject_unknown(base, loose, frozenset())
    folders: list[FolderInventory] = []
    for uuid in folder_ids:
        folder = base / uuid
        subdirs, files = list_directory(folder, allow_managed_source=allow_managed_source)
        _reject_unknown(folder, subdirs, frozenset({"backuprecords"}))
        _reject_unknown(folder, files, frozenset({"backupfolder.json"}))
        if "backupfolder.json" not in files:
            raise ArqUnsupportedRecordError(f"Missing backupfolder.json in {uuid!r}")
        folder_raw = read(folder / "backupfolder.json")
        meta = decode_backup_folder(folder_raw, keyset)
        LogicalPath.from_local_path(meta.local_path)
        records: dict[PathParts, BackupRecordDoc] = {}
        total = incomplete = unsupported = 0
        paths = (
            _record_paths(folder / "backuprecords", managed=allow_managed_source)
            if "backuprecords" in subdirs
            else ()
        )
        for path in paths:
            parts = path.relative_to(root).parts
            total += 1
            obj = decode_record_object(read(path), keyset)
            incomplete += obj.get("isComplete") is False
            try:
                doc = parse_backup_record_json(
                    obj,
                    expected_plan_uuid=plan_uuid,
                    expected_folder_uuid=uuid,
                    extra_namespaces=extra,
                )
                if doc.relative_path is not None and doc.relative_path != "/" + "/".join(parts):
                    raise ArqUnsupportedRecordError("Mismatched record location")
            except ArqUnsupportedRecordError:
                if not inspect_only and uuid not in dropped:
                    raise
                unsupported += 1
                continue
            records[parts] = doc
        folders.append(
            FolderInventory(uuid, meta, folder_raw, records, total, incomplete, unsupported)
        )
    return Inventory(
        config, keyset, extra, metadata, tuple(history_dirs), tuple(folders), bytes_read
    )


def _json_strings(value: JsonValue) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield name
            yield from _json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _json_strings(item)


def check_dropped_folder_metadata(inventory: Inventory, dropped: frozenset[str]) -> None:
    if not dropped:
        return
    identifiers = {uuid.casefold() for uuid in dropped}
    for parts, raw in inventory.metadata.items():
        if len(parts) != 2 or parts[-1] not in ("backupfolders.json", "backupplan.json"):
            continue
        try:
            # backupfolders.json is plaintext in real encrypted sets; backupplan.json is ARQO.
            obj = decode_metadata_json(
                raw, inventory.keyset, allow_plaintext=parts[-1] == "backupfolders.json"
            )
        except ArqPurgeError as exc:
            raise ArqUnsupportedRecordError("Cannot validate dropped folder metadata") from exc
        for text in _json_strings(obj):
            folded = text.casefold()
            if any(uuid in folded for uuid in identifiers):
                raise ArqUnsupportedRecordError("Metadata references a dropped folder")


@dataclass(frozen=True, slots=True)
class _ErrorPath:
    absolute: PathParts
    removal: LogicalPath | None
    is_dir: bool | None
    stored: Node | None
    ambiguous: bool


def _error_path(
    text: str,
    *,
    local: bool,
    root: LogicalPath,
    rules: RuleSet,
    is_dir: bool | None,
    dropped: bool,
    source: tuple[ObjectReader, Node] | None,
) -> _ErrorPath:
    parts = parse_posix_parts(text, require_absolute=local)
    base = root.absolute
    rooted = same_components(parts[: len(base)], base, case_sensitive=rules.case_sensitive)
    if local or (text.startswith("/") and rooted):
        absolute = parts
    else:
        absolute = base + parts
        rooted = True
    stored = None
    ambiguous = False
    if source is not None and rooted and (rules.rules or dropped):
        stored, ambiguous = _stored_error_node(*source, root, absolute, rules)
        if is_dir is None and stored is not None:
            is_dir = stored.is_tree
    removal = None
    if dropped:
        removal = LogicalPath(absolute[: len(base)] if rooted else absolute, ())
    else:
        for depth in range(1 if absolute else 0, len(absolute) + 1):
            prefix = absolute[:depth]
            relative = prefix[len(base) :] if rooted else ()
            if rules.match(prefix, relative, is_dir=is_dir if depth == len(absolute) else True):
                removal = LogicalPath(prefix, ())
                break
    return _ErrorPath(absolute, removal, is_dir, stored, ambiguous)


def _stored_error_node(
    reader: ObjectReader, node: Node, root: LogicalPath, absolute: PathParts, rules: RuleSet
) -> tuple[Node | None, bool]:
    """Resolve a unique node; defer collision rejection until an error would be discarded."""
    for part in absolute[len(root.absolute) :]:
        if node.tree_blob_loc is None:
            return None, False
        tree = decode_tree(reader.plaintext(node.tree_blob_loc))
        key = component_key(part, case_sensitive=rules.case_sensitive)
        matches = [
            child
            for name, child in tree.children
            if component_key(name, case_sensitive=rules.case_sensitive) == key
        ]
        if not matches:
            return None, False
        if len(matches) > 1:
            return None, True
        node = matches[0]
    return node, False


def filter_errors(
    obj: JsonObject,
    root: LogicalPath,
    rules: RuleSet,
    *,
    warnings: set[str] | None = None,
    dropped: bool = False,
    log: Authorizations | None = None,
    source: tuple[ObjectReader, Node] | None = None,
    destination: bool = False,
) -> tuple[list[JsonValue], int]:
    """Validate both paths and commit authorizations only for discarded errors."""

    def warn(message: str) -> None:
        if warnings is not None:
            warnings.add(message)
        else:
            logging.getLogger(__name__).warning(message)

    retained: list[JsonValue] = []
    errors = require_list(obj.get("backupRecordErrors", []), "backupRecordErrors")
    if "errorCount" in obj and require_uint(obj["errorCount"]) != len(errors):
        raise ArqFormatError("Record error count mismatch")
    resolved: list[tuple[JsonValue, list[_ErrorPath]]] = []
    # Index protected descendants named by other errors using matcher equivalence.
    descendants: dict[PathParts, set[tuple[PathParts, bool | None]]] = {}

    def key(parts: PathParts) -> PathParts:
        return tuple(component_key(part, case_sensitive=rules.case_sensitive) for part in parts)

    for entry in errors:
        error = require_object(entry, "record error")
        if not ("localPath" in error or "relativePath" in error):
            raise ArqFormatError("Record error lacks a supported path")
        is_dir = (
            require_bool(error["pathIsDirectory"], "pathIsDirectory")
            if "pathIsDirectory" in error
            else None
        )
        paths = [
            _error_path(
                require_str(error[name], name),
                local=name == "localPath",
                root=root,
                rules=rules,
                is_dir=is_dir,
                dropped=dropped,
                source=source,
            )
            for name in ("localPath", "relativePath")
            if name in error
        ]
        resolved.append((entry, paths))
        if rules.protected and len(errors) > 1:
            for path in paths:
                for depth in range(1, len(path.absolute) + 1):
                    prefix = path.absolute[:depth]
                    kind = path.is_dir if depth == len(path.absolute) else True
                    matches = rules.protected.matching_rules(LogicalPath(prefix, ()), is_dir=kind)
                    if matches:
                        normalized = key(prefix)
                        for index in range(depth):
                            descendants.setdefault(normalized[:index], set()).add((prefix, kind))
    for entry, paths in resolved:
        excluded = [p.removal is not None for p in paths]
        conflict = len(paths) == 2 and not same_components(
            paths[0].absolute, paths[1].absolute, case_sensitive=rules.case_sensitive
        )
        if not dropped and (conflict or not all(excluded)):
            if conflict or len(set(excluded)) > 1:
                warn("Record error localPath and relativePath disagree; retaining error")
            retained.append(entry)
            continue
        pending = Authorizations()
        try:
            for path in paths:
                removal = path.removal
                assert removal is not None
                check = ProtectionCheck(
                    rules,
                    removal,
                    "--drop-folder" if dropped else "record error",
                    path.is_dir if removal.absolute == path.absolute and not dropped else True,
                    pending,
                )
                check.check_path(path.absolute, path.is_dir, possible_descendants=True)
                if path.is_dir is not False and rules.protected:
                    for child, kind in descendants.get(key(path.absolute), ()):
                        raw = path.absolute + child[len(path.absolute) :]
                        check.check_path(raw, kind, possible_descendants=False)
                    if source is not None and path.stored is not None:
                        RemovalAudit(source[0], rules).check_error_descendants(
                            path.stored, path.absolute, check
                        )
        except ProtectionConflict as exc:
            if dropped:
                raise
            warn(f"{exc}; retaining record error")
            retained.append(entry)
            continue
        for path in paths:
            if path.ambiguous:
                raise ArqSafetyError(
                    f"Sibling name collision on record error path {path.absolute!r}"
                )
        # The source tree and other errors that justified retention can both
        # be absent after rewrite. Only source comparison can prove the exact list.
        if (
            destination
            and rules.protected
            and any(
                path.is_dir is not False
                and rules.protected.could_match_new_descendant(path.absolute)
                for path in paths
            )
        ):
            warn("Cannot rule out a removed protected descendant; retaining record error")
            retained.append(entry)
            continue
        if log is not None:
            log.merge(pending)
    return retained, len(errors) - len(retained)


def expects_decoded_size(node: Node) -> bool:
    return (
        not node.is_tree
        and not node.deleted
        and not (node.v4_ext and node.v4_ext.is_sparse)
        and not stat.S_ISLNK(node.mac_st_mode)
    )


def validate_decoded_size(node: Node, data_size: int) -> None:
    if expects_decoded_size(node) and data_size != node.item_size:
        raise ArqFormatError("Regular file decoded size mismatch")


def validate_root_version(declared: int | None, actual: int) -> None:
    if declared is not None and declared != actual:
        raise ArqFormatError("Declared nodeTreeVersion differs from root tree version")


class _Verifier:
    def __init__(self, rules: RuleSet, *, strict_storage: bool = False) -> None:
        self.rules = rules
        self.strict_storage = strict_storage
        self.packed_bytes = 0
        self.dead_pack_bytes = 0
        self.dead_packs: dict[str, KeptPack] = {}
        self.errors: list[str] = []
        self.records = self.packs = self.unpacked = self.excluded = self.orphans = 0
        self.active: set[PhysicalKey] = set()
        self.trees: set[PhysicalKey] = set()
        self.blob_lengths: dict[PhysicalKey, int] = {}
        self.paths = PathIds()
        self.checked: dict[tuple[PhysicalKey, int], tuple[int, int, int]] = {}

    def check_size(self, expected: int, keys: tuple[tuple[PhysicalKey, int], ...]) -> None:
        if sum(self.blob_lengths[key] * count for key, count in keys) != expected:
            raise ArqFormatError("Regular file decoded size mismatch")

    def record_done(self, progress: ProgressTracker | None) -> None:
        self.records += 1
        if progress is not None:
            progress.record_done()

    def visit(
        self, pipeline: BlobPipeline, node: Node, path: LogicalPath, declared: int | None = None
    ) -> None:
        reader = pipeline.reader
        if self.rules.match(path.absolute, path.relative, is_dir=node.is_tree):
            self.excluded += 1
        pipeline.submit_node(node)
        # Verify writes nothing: check sizes once the node's blobs are consumed, not per tree.
        # Defer only the expected size and key multiplicities, never the decoded node.
        if expects_decoded_size(node):
            keys = tuple(Counter(map(reader.claim, node.data_blob_locs)).items())
            pipeline.after(partial(self.check_size, node.item_size, keys), len(keys))
        tree_loc = node.tree_blob_loc
        if tree_loc is None:
            return
        key = reader.claim(tree_loc)
        if key in self.active:
            raise ArqFormatError("Cyclic tree")
        path_id = self.paths.intern(path)
        cached = self.checked.get((key, path_id))
        if cached is None:
            self.active.add(key)
            tree = decode_tree(reader.plaintext(tree_loc))
            self.trees.add(key)
            if reader.progress is not None:
                reader.progress.trees = len(self.trees)
            size = count = 0
            for name, child in tree.children:
                self.visit(pipeline, child, path.child(name))
                if not child.deleted:
                    size += child.item_size
                    count += child.contained_files_count if child.is_tree else 1
            self.active.remove(key)
            cached = (size, count, tree.version)
            self.checked[key, path_id] = cached
        validate_root_version(declared, cached[2])
        if cached[:2] != (node.item_size, node.contained_files_count):
            raise ArqVerificationError("Directory aggregate mismatch")

    def coverage(self, reader: ObjectReader) -> None:
        plan = reader.root / reader.plan
        seen: set[str] = set()
        for path, info in object_file_stats(
            plan, reader.unpacked_dirs, allow_managed_source=reader.allow_managed
        ):
            relative = "/" + path.relative_to(reader.root).as_posix()
            seen.add(relative)
            if path.relative_to(plan).parts[0] in reader.unpacked_dirs:
                self.unpacked += 1
                if (relative,) not in reader.claims:
                    self.orphans += 1
                continue
            self.packs += 1
            if relative not in reader.ranges or not path.name.endswith(".pack"):
                self.orphans += 1
                continue
            # Claims are disjoint, deduplicated and individually checked in bounds.
            size = info.st_size
            self.packed_bytes += size
            dead = size - sum(end - start for start, end in reader.ranges[relative])
            if dead:
                self.dead_pack_bytes += dead
                if self.strict_storage:
                    self.dead_packs[relative] = KeptPack(size, dead, reader.ranges[relative])
        if any(key[0] not in seen for key in reader.claims):
            self.errors.append("Object missing from destination inventory")

    def run(
        self,
        target_root: Path,
        plan_uuid: str,
        password: str | None,
        allow_managed_source: bool,
        progress: ProgressCallback | None,
        jobs: int,
        proofs: dict[str, KeptPackProof] | None,
        source: ObjectReader | None,
        io: PhaseIO | None,
    ) -> None:
        inventory = read_inventory(
            target_root, plan_uuid, password, allow_managed_source=allow_managed_source
        )
        check_dropped_folder_metadata(inventory, self.rules.drop_folder_uuids)
        reader = ObjectReader(
            target_root,
            plan_uuid,
            inventory.config,
            inventory.keyset,
            additional_unpacked_dirs=inventory.additional_unpacked_dirs,
            allow_managed_source=allow_managed_source,
        )
        with closing(reader):
            if proofs is not None:
                if (
                    source is None
                    or reader.config != source.config
                    or reader.keyset != source.keyset
                ):
                    raise ArqVerificationError("Kept pack decoding context changed")
                # Seed only the authenticated descriptors. submit() still claims
                # each output descriptor before looking up the decoded length.
                for name, proof in proofs.items():
                    for offset, length, size in zip(
                        proof.offsets, proof.lengths, proof.sizes, strict=True
                    ):
                        self.blob_lengths[name, offset, length] = size
            if progress is not None:
                reader.progress = ProgressTracker(
                    progress, "verify", sum(f.total for f in inventory.folders)
                )

            def remember(
                key: PhysicalKey, loc: BlobLoc, raw: bytes, info: os.stat_result, size: int
            ) -> None:
                self.blob_lengths[key] = size
                if reader.progress is not None:
                    reader.progress.blobs = len(self.blob_lengths)

            if reader.progress is not None:
                reader.progress.blobs = len(self.blob_lengths)
            with BlobPipeline(reader, jobs, self.blob_lengths, remember) as pipeline:
                self.check_records(inventory, pipeline)
            reader.validate_ranges()
            if proofs is not None:
                for name, proof in proofs.items():
                    for loc, _ in proof.descriptors(name):
                        if reader.claims.get((name, loc.offset, loc.length)) != loc:
                            raise ArqVerificationError("Kept blob descriptor changed")
            if io is not None:
                io.bytes_read += inventory.bytes_read + reader.bytes_read
            self.coverage(reader)
            reader.revalidate()

    def check_records(self, inventory: Inventory, pipeline: BlobPipeline) -> None:
        reader = pipeline.reader
        for folder in inventory.folders:
            if self.rules.should_drop_folder(folder.uuid) or self.rules.matches_root(
                LogicalPath.from_local_path(folder.meta.local_path).absolute
            ):
                self.excluded += 1
            for doc in folder.records.values():
                root = LogicalPath.from_local_path(doc.local_path)
                if self.rules.matches_root(root.absolute) and not self.rules.match(
                    root.absolute, ()
                ):
                    self.excluded += 1
                _, removed = filter_errors(
                    doc.original, root, self.rules, source=(reader, doc.node), destination=True
                )
                self.excluded += removed
                self.visit(pipeline, doc.node, root, doc.node_tree_version)
                # Count the record only once all of its blobs and sizes are checked.
                pipeline.after(partial(self.record_done, reader.progress))


def _verify_kept_packs(
    target_root: Path,
    source: ObjectReader,
    planned: dict[str, KeptPack],
    actual: dict[str, KeptPack],
    max_unused_percent: int,
    proofs: dict[str, KeptPackProof] | None = None,
) -> None:
    for name, pack in actual.items():
        expected = planned.get(name)
        if (
            expected is None
            or (expected.size, expected.dead, expected.ranges)
            != (pack.size, pack.dead, pack.ranges)
            or pack.dead * 100 > pack.size * max_unused_percent
        ):
            raise ArqVerificationError("Unreferenced pack bytes outside kept ranges")
        if proofs is None:
            # Referenced bytes are already authenticated, but the gaps have no blob IDs.
            with (
                open_regular_file(
                    source.root / name[1:], allow_managed_source=source.allow_managed
                ) as original,
                open_regular_file(target_root / name[1:]) as copy,
            ):
                while chunk := original.read(1024 * 1024):
                    if copy.read(len(chunk)) != chunk:
                        raise ArqVerificationError("Kept pack differs from source")
                if copy.read(1):
                    raise ArqVerificationError("Kept pack differs from source")
        # Carry the expected removal accounting into the independent source walk
        # only after matching the actual destination ranges.
        actual[name] = expected


def check_proof_versions(
    source: ObjectReader,
    proofs: dict[str, KeptPackProof],
    staged: dict[PathParts, tuple[int, ...]],
) -> None:
    """Re-stat each source pack and match both exact file versions compared.

    Versions include device, inode, size, mtime and ctime. A proof without a
    staged version never had its copy compared.
    """
    for name, proof in proofs.items():
        parts = tuple(name.split("/")[2:])
        with open_regular_file(
            source.root / name[1:], allow_managed_source=source.allow_managed
        ) as stream:
            current = file_version(os.fstat(stream.fileno()))
        if (
            current != proof.source_version
            or not proof.staged_version
            or staged.get(parts) != (0, *proof.staged_version)
        ):
            raise ArqVerificationError("Kept pack changed after comparison")


def verify_backup_set(
    target_root: Path,
    plan_uuid: str,
    *,
    password: str | None = None,
    rules: RuleSet | None = None,
    allow_managed_source: bool = False,
    progress: ProgressCallback | None = None,
    strict_storage: bool = False,
    source_root: Path | None = None,
    max_unused_percent: int = 10,
    max_unused_total: int | None = None,
    jobs: int = DEFAULT_JOBS,
    _planned_packs: tuple[ObjectReader, dict[str, KeptPack]] | None = None,
    _proofs: dict[str, KeptPackProof] | None = None,
    _io: PhaseIO | None = None,
) -> VerificationReport:
    """Strict storage rejects orphans and dead bytes except in proven source copies."""
    strict_storage = strict_storage or max_unused_total is not None
    verifier = _Verifier(rules or RuleSet(()), strict_storage=strict_storage)
    records_compared = trees_compared = 0
    try:
        config = PackConfig(
            max_unused_percent=max_unused_percent, max_unused_total=max_unused_total
        )
        before = record_inventory_stats(
            target_root, plan_uuid, allow_managed_source=allow_managed_source, include_objects=True
        )
        source = _planned_packs[0] if _planned_packs is not None else None
        if _proofs is not None:
            if (
                source is None
                or _planned_packs is None
                or not _planned_packs[1].keys() <= _proofs.keys()
            ):
                raise ArqVerificationError("Missing kept pack proofs")
            check_proof_versions(source, _proofs, before)
        verifier.run(
            target_root,
            plan_uuid,
            password,
            allow_managed_source,
            progress,
            jobs,
            _proofs,
            source,
            _io,
        )
        if (
            max_unused_total is not None
            and verifier.dead_pack_bytes * 100 > verifier.packed_bytes * max_unused_total
        ):
            raise ArqVerificationError("Output exceeds total unused pack budget")
        if _planned_packs is not None and verifier.dead_packs.keys() != _planned_packs[1].keys():
            raise ArqVerificationError("Unexpected set of packs with dead bytes")
        if verifier.dead_packs:
            if _planned_packs is not None:
                # The publishing rewrite retains its source versions for final revalidation.
                _verify_kept_packs(
                    target_root, *_planned_packs, verifier.dead_packs, max_unused_percent, _proofs
                )
            elif source_root is not None:
                inventory = read_inventory(
                    source_root, plan_uuid, password, dropped=verifier.rules.drop_folder_uuids
                )
                with closing(
                    ObjectReader(
                        source_root,
                        plan_uuid,
                        inventory.config,
                        inventory.keyset,
                        additional_unpacked_dirs=inventory.additional_unpacked_dirs,
                    )
                ) as reader:
                    planned = plan_packs(reader, inventory, verifier.rules, config)
                    _verify_kept_packs(
                        target_root, reader, planned, verifier.dead_packs, max_unused_percent
                    )
                    reader.revalidate()
                del planned, reader
            else:
                verifier.errors.append("Unreferenced pack bytes")
        if source_root is not None and not (
            verifier.errors or verifier.excluded or (verifier.orphans and strict_storage)
        ):
            from .compare import compare_with_source

            try:
                result = compare_with_source(
                    source_root,
                    target_root,
                    plan_uuid,
                    verifier.rules,
                    password=password,
                    progress=progress,
                    kept_packs=verifier.dead_packs,
                    allow_removed=max_unused_total is not None,
                )
                records_compared = result.records_compared
                trees_compared = result.trees_compared
            except (ArqPurgeError, OSError, RecursionError, OverflowError) as exc:
                if isinstance(exc, ArqInvalidPasswordError) and password is None:
                    raise
                verifier.errors.append(f"Source equivalence failed: {exc}")
        if before != record_inventory_stats(
            target_root, plan_uuid, allow_managed_source=allow_managed_source, include_objects=True
        ):
            verifier.errors.append("Target inventory changed during verification")
    except ArqInvalidPasswordError:
        raise
    except ArqPurgeError as exc:
        verifier.errors.append(str(exc))
    except (OSError, RecursionError, OverflowError):
        verifier.errors.append("Cannot safely traverse backup set")
    if verifier.excluded:
        verifier.errors.append("Excluded paths found")
    if verifier.orphans and strict_storage:
        verifier.errors.append("Orphan files found")
    return VerificationReport(
        passed=not verifier.errors,
        source_records_compared=records_compared,
        source_trees_compared=trees_compared,
        records_checked=verifier.records,
        trees_checked=len(verifier.trees),
        blobs_checked=len(verifier.blob_lengths),
        pack_files_checked=verifier.packs,
        unpacked_files_checked=verifier.unpacked,
        excluded_paths_found=verifier.excluded,
        orphan_files_found=verifier.orphans,
        errors=tuple(verifier.errors),
        unreferenced_pack_bytes=verifier.dead_pack_bytes,
    )


def assert_verified(report: VerificationReport) -> None:
    if not report.passed:
        raise ArqVerificationError("; ".join(report.errors) or "Backup verification failed")


def check_fresh(
    source_root: Path,
    live_root: Path,
    new_root: Path,
    plan_uuid: str,
    rules: RuleSet,
    *,
    password: str | None = None,
    progress: ProgressCallback | None = None,
    max_unused_percent: int = 10,
    max_unused_total: int | None = None,
    jobs: int = DEFAULT_JOBS,
) -> VerificationReport:
    """Complete cutover gate. Raise on inventory, replacement or equivalence failure."""
    check_distinct_roots_and_live_inventory(source_root, live_root, new_root, plan_uuid)
    report = verify_backup_set(
        new_root,
        plan_uuid,
        rules=rules,
        password=password,
        progress=progress,
        strict_storage=True,
        max_unused_percent=max_unused_percent,
        max_unused_total=max_unused_total,
        jobs=jobs,
        source_root=source_root,
    )
    assert_verified(report)
    return report
