"""Run-local physical object validation and raw pack compaction."""

from __future__ import annotations

import os
from collections import Counter, OrderedDict
from contextlib import ExitStack
from dataclasses import dataclass, replace
from itertools import pairwise
from pathlib import Path
from sys import intern
from typing import BinaryIO, Literal, TypeAlias
from uuid import uuid4

from .crypto import (
    Arq7KeySet,
    compute_blob_identifier,
    decrypt_arqo,
    encrypt_arqo,
    is_arqo_encrypted,
)
from .errors import ArqFormatError, ArqSafetyError
from .format import compress_arq, decompress_arq, require_str
from .model import BackupConfig, BlobLoc, CompressionType
from .report import PackMigrationReport, ProgressTracker
from .storage import (
    PACK_NAMESPACES,
    UNPACKED_NAMESPACES,
    atomic_writer,
    file_version,
    link_verified_file,
    open_regular_file,
    stage_bytes,
    staged_directory,
    validate_component,
    validate_storage_rel_path,
)

PhysicalKey: TypeAlias = tuple[str, int, int] | tuple[str]
PackNamespace: TypeAlias = Literal["blobpacks", "largeblobpacks", "treepacks"]


@dataclass(frozen=True, slots=True)
class PackConfig:
    """copy_mode='copy' is the strictly source-immutable default.

    'hardlink' changes source st_nlink/st_ctime and requires a dedicated immutable snapshot.
    """

    blob_pack_target_bytes: int = 64 * 1024 * 1024
    large_pack_target_bytes: int = 512 * 1024 * 1024
    tree_pack_target_bytes: int = 64 * 1024 * 1024
    max_arq_restore_offset_or_length: int = 1_000_000_000
    copy_mode: Literal["copy", "hardlink"] = "copy"
    max_unused_percent: int = 10

    def __post_init__(self) -> None:
        if type(self.max_unused_percent) is not int or not 0 <= self.max_unused_percent <= 100:
            raise ArqFormatError("Invalid maximum unused percentage")
        if (
            min(
                self.blob_pack_target_bytes,
                self.large_pack_target_bytes,
                self.tree_pack_target_bytes,
            )
            <= 0
            or not 0 < self.max_arq_restore_offset_or_length <= 1_000_000_000
        ):
            raise ArqFormatError("Invalid pack limits")
        if self.copy_mode not in ("copy", "hardlink"):
            raise ArqFormatError("Invalid copy mode")

    def validate_source_access(self, *, allow_managed_source: bool) -> None:
        if allow_managed_source and self.copy_mode == "hardlink":
            raise ArqSafetyError("Hardlinks are prohibited with managed-source access")


@dataclass(frozen=True, slots=True)
class KeptPack:
    size: int
    dead: int
    ranges: list[tuple[int, int]]


class PackWriter:
    """One append stream; a missing staging root selects the counting sink."""

    def __init__(
        self,
        staging_root: Path | None,
        plan_uuid: str,
        namespace: PackNamespace,
        config: PackConfig = PackConfig(),
    ) -> None:
        validate_component(plan_uuid)
        if namespace not in PACK_NAMESPACES:
            raise ArqSafetyError("Unknown pack namespace")
        self.root = staging_root
        self.plan = plan_uuid
        self.namespace = namespace
        self.target = {
            "blobpacks": config.blob_pack_target_bytes,
            "largeblobpacks": config.large_pack_target_bytes,
            "treepacks": config.tree_pack_target_bytes,
        }[namespace]
        self.limit = config.max_arq_restore_offset_or_length
        self._stack = ExitStack()
        self._stream: BinaryIO | None = None
        self._path = ""
        self._offset = 0
        self.pack_count = 0
        self.total_bytes = 0

    def append(self, raw: bytes) -> tuple[str, int, int]:
        return self._append(len(raw), raw)

    def count(self, size: int) -> tuple[str, int, int]:
        if self.root is not None:
            raise ArqSafetyError("Counting is only permitted during dry-run")
        return self._append(size, None)

    def _append(self, size: int, raw: bytes | None) -> tuple[str, int, int]:
        if size > self.limit:
            raise ArqFormatError("Object exceeds Arq restore length bound")
        if self._offset and (self._offset + size > self.target or self._offset > self.limit):
            self.finalize()
        if not self._path:
            # Arq convention: uppercase UUID; the first two characters name the shard
            # directory and are omitted from the file name (e.g. 26/96A882-52E1-....pack).
            identifier = str(uuid4()).upper()
            name = identifier[2:] + ".pack"
            parts = (self.plan, self.namespace, identifier[:2])
            self._path = "/" + "/".join((*parts, name))
            if self.root is not None:
                directory = staged_directory(self.root, parts)
                self._stream = self._stack.enter_context(atomic_writer(directory / name))
            self.pack_count += 1
        offset = self._offset
        if self._stream is not None:
            assert raw is not None
            self._stream.write(raw)
        self._offset += size
        self.total_bytes += size
        return self._path, offset, size

    def finalize(self) -> None:
        self._stack.close()
        self._stream = None
        self._offset = 0
        self._path = ""

    def abort(self) -> None:
        failure = ArqSafetyError("Aborting partial pack")
        self._stack.__exit__(type(failure), failure, None)


class ObjectReader:
    """Validate claims before any cache lookup. Each run owns a fresh index."""

    def __init__(
        self,
        root: Path,
        plan_uuid: str,
        config: BackupConfig,
        keyset: Arq7KeySet | None,
        *,
        additional_unpacked_dirs: frozenset[str] = frozenset(),
        allow_managed_source: bool = False,
    ) -> None:
        validate_component(plan_uuid)
        if config.is_encrypted != (keyset is not None):
            raise ArqFormatError("Keyset inconsistent with backup configuration")
        self.root = root
        self.plan = plan_uuid
        self.config = config
        self.keyset = keyset
        self.allow_managed = allow_managed_source
        self.unpacked_dirs = UNPACKED_NAMESPACES | additional_unpacked_dirs
        self.claims: dict[PhysicalKey, BlobLoc] = {}
        self.ranges: dict[str, list[tuple[int, int]]] = {}
        self._fds: OrderedDict[str, int] = OrderedDict()
        self.progress: ProgressTracker | None = None
        self._file_versions: dict[str, tuple[int, ...]] = {}
        # Explicit hardlink mode legitimately bumps the source inode's ctime and link count.
        self.relinked: set[str] = set()
        self.multilinked: set[str] = set()

    def pack_version(self, path: str) -> tuple[int, ...]:
        return self._file_versions[path]

    def claim(self, loc: BlobLoc) -> PhysicalKey:
        path = require_str(loc.relative_path)
        validate_storage_rel_path(
            path, self.plan, namespaces=PACK_NAMESPACES if loc.is_packed else self.unpacked_dirs
        )
        if not (0 <= loc.offset <= 1_000_000_000 and 0 <= loc.length <= 1_000_000_000):
            raise ArqFormatError("Invalid blob bounds")
        if loc.is_packed:
            path = intern(path)
        key: PhysicalKey = (path, loc.offset, loc.length) if loc.is_packed else (path,)
        previous = self.claims.get(key)
        if previous is not None:
            # Standalone objects are whole files; their wire offsets are not used.
            if replace(previous, offset=loc.offset, length=loc.length) != loc:
                raise ArqFormatError("Conflicting descriptors for the same physical object")
            return key
        if loc.is_packed:
            intervals = self.ranges.setdefault(path, [])
            if loc.length:
                intervals.append((loc.offset, loc.offset + loc.length))
            if path is not loc.relative_path:
                loc = replace(loc, relative_path=path)
        self.claims[key] = loc
        return key

    def validate_ranges(self) -> None:
        """Check all claims once traversal is complete, before accepting any result."""
        for intervals in self.ranges.values():
            intervals.sort()
            if any(end > start for (_, end), (start, _) in pairwise(intervals)):
                raise ArqFormatError("Overlapping source pack ranges")

    def close(self) -> None:
        while self._fds:
            os.close(self._fds.popitem()[1])

    @property
    def referenced_bytes(self) -> int:
        return sum(version[2] for version in self._file_versions.values())

    def _bounds(self, loc: BlobLoc) -> tuple[int, os.stat_result, int, int]:
        path = self.claim(loc)[0]
        fd = self._fds.get(path)
        if fd is None:
            if len(self._fds) >= 64:
                os.close(self._fds.popitem(last=False)[1])
            with open_regular_file(
                self.root / path[1:], allow_managed_source=self.allow_managed
            ) as stream:
                info = os.fstat(stream.fileno())
                # Keep only the checked file, not its parent directory or stream.
                fd = os.dup(stream.fileno())
                self._fds[path] = fd
        else:
            self._fds.move_to_end(path)
            info = os.fstat(fd)
        if loc.is_packed and info.st_nlink > 1:
            self.multilinked.add(path)
        version = file_version(info)
        previous = self._file_versions.setdefault(path, version)
        if path in self.relinked:
            previous, version = previous[:4], version[:4]
        if previous != version:
            raise ArqSafetyError("Source object changed between reads")
        length = loc.length if loc.is_packed else info.st_size
        offset = loc.offset if loc.is_packed else 0
        if offset + length > info.st_size or length > 1_000_000_000:
            raise ArqFormatError("Object outside file bounds")
        return fd, info, offset, length

    def checked_length(self, loc: BlobLoc) -> int:
        return self._bounds(loc)[3]

    def read(self, loc: BlobLoc) -> tuple[bytes, os.stat_result]:
        fd, info, offset, length = self._bounds(loc)
        raw = os.pread(fd, length, offset)
        if file_version(os.fstat(fd)) != file_version(info):
            raise ArqSafetyError("Source changed during read")
        if len(raw) != length:
            raise ArqFormatError("Truncated blob")
        if self.progress is not None:
            self.progress.read(length)
        return raw, info

    def identifier(self, plaintext: bytes) -> str:
        return compute_blob_identifier(
            plaintext,
            self.config.blob_identifier_type,
            self.keyset.blob_id_salt if self.keyset else b"",
        )

    def decode(self, loc: BlobLoc, raw: bytes) -> bytes:
        stored = decrypt_arqo(raw, self.keyset) if self.keyset else raw
        plaintext = decompress_arq(stored, loc.compression_type)
        if self.identifier(plaintext) != loc.blob_identifier:
            raise ArqFormatError("Blob identifier mismatch")
        return plaintext

    def plaintext(self, loc: BlobLoc) -> bytes:
        raw, _ = self.read(loc)
        return self.decode(loc, raw)

    def revalidate(self) -> int:
        """Re-check every object file read in this run; a live Arq agent may have pruned it."""
        for path, version in self._file_versions.items():
            try:
                with open_regular_file(
                    self.root / path[1:], allow_managed_source=self.allow_managed
                ) as stream:
                    current = file_version(os.fstat(stream.fileno()))
            except ArqSafetyError as exc:
                raise ArqSafetyError("Source object disappeared during rewrite") from exc
            if path in self.relinked:
                current, version = current[:4], version[:4]
            if current != version:
                raise ArqSafetyError("Source object changed during rewrite")
        return len(self._file_versions)


def _copy_pack(source: BinaryIO, target: BinaryIO, size: int) -> int:
    """Return bytes transferred by the kernel (not necessarily cloned)."""
    copied = 0
    if hasattr(os, "copy_file_range"):
        while copied < size:
            try:
                count = os.copy_file_range(
                    source.fileno(), target.fileno(), min(size - copied, 1 << 30)
                )
            except OSError:
                break
            if not count:
                break
            copied += count
    remaining = size - copied
    while remaining:
        chunk = source.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise ArqSafetyError("Truncated source pack during copy")
        target.write(chunk)
        remaining -= len(chunk)
    return copied


class BlobMigrator:
    def __init__(
        self,
        source_root: Path,
        plan_uuid: str,
        config: BackupConfig,
        keyset: Arq7KeySet | None = None,
        *,
        staging_root: Path | None = None,
        pack_config: PackConfig = PackConfig(),
        additional_unpacked_dirs: frozenset[str] = frozenset(),
        allow_managed_source: bool = False,
        read_data: bool = True,
    ) -> None:
        pack_config.validate_source_access(allow_managed_source=allow_managed_source)
        if not read_data and staging_root is not None:
            raise ArqSafetyError("Trees-only requires dry-run")
        self.read_data = read_data
        self.reader = ObjectReader(
            source_root,
            plan_uuid,
            config,
            keyset,
            additional_unpacked_dirs=additional_unpacked_dirs,
            allow_managed_source=allow_managed_source,
        )
        self.root = staging_root
        self.config = pack_config
        self._normal = PackWriter(staging_root, plan_uuid, "blobpacks", pack_config)
        self._large = PackWriter(staging_root, plan_uuid, "largeblobpacks", pack_config)
        self._trees = PackWriter(staging_root, plan_uuid, "treepacks", pack_config)
        self._migrated: dict[PhysicalKey, tuple[BlobLoc, int]] = {}
        self._written: dict[tuple[str, bool, CompressionType], BlobLoc] = {}
        self.kept: dict[str, KeptPack] = {}
        self._kernel_bytes = 0
        self._kept_blobs = 0
        self._reused_trees: set[PhysicalKey] = set()
        self._unpacked_bytes = 0
        self._unpacked_count = 0
        self.tree_rewrite_cache_hits = 0
        self._dedup_hits = 0
        self.warnings: set[str] = set()
        if not read_data:
            self.warnings.add("Trees-only dry-run: data, ACL and xattr blobs were not verified")

    def migrate(self, loc: BlobLoc) -> BlobLoc:
        return self.migrate_with_size(loc)[0]

    def migrate_with_size(self, loc: BlobLoc) -> tuple[BlobLoc, int]:
        key = self.reader.claim(loc)
        if key in self._migrated:
            previous, length = self._migrated[key]
            return (previous if loc.is_packed else loc), length
        raw = None
        decoded_size = 0
        if self.read_data:
            raw, info = self.reader.read(loc)
            size = len(raw)
            decoded_size = len(self.reader.decode(loc, raw))
            if self.reader.keyset is None and is_arqo_encrypted(raw):
                self.warnings.add(
                    "Unencrypted object begins with ARQO; magic-based readers may fail"
                )
        else:
            size = self.reader.checked_length(loc)
        if key[0] in self.kept:
            result = loc
            self._kept_blobs += 1
        elif loc.is_packed:
            writer = self._large if loc.is_large_pack else self._normal
            path, offset, length = writer.count(size) if raw is None else writer.append(raw)
            result = replace(loc, relative_path=path, offset=offset, length=length)
        else:
            if self.config.copy_mode == "hardlink":
                self.warnings.add("Hardlinked objects require immutable source and destination")
            parts = tuple(key[0][1:].split("/"))
            if self.root is not None:
                assert raw is not None
                if self.config.copy_mode == "copy":
                    stage_bytes(self.root, parts, raw)
                else:
                    directory = staged_directory(self.root, parts[:-1])
                    link_verified_file(
                        self.reader.root.joinpath(*parts),
                        directory / parts[-1],
                        info,
                        allow_managed_source=self.reader.allow_managed,
                    )
                    self.reader.relinked.add(key[0])
            self._unpacked_bytes += size
            self._unpacked_count += 1
            # Unpacked offsets and lengths are ignored; preserve their wire values.
            result = loc
        self._migrated[key] = (result, decoded_size)
        if self.reader.progress is not None:
            self.reader.progress.blobs = len(self._migrated) - self._kept_blobs
        return result, decoded_size

    def write_tree(self, source: BlobLoc, rewritten: bytes | None) -> BlobLoc:
        """None means no change to the encoded tree, even if its pack must move."""
        if rewritten is None:
            identity = self.reader.claim(source)
            self._reused_trees.add(identity)
            if not source.is_packed:
                return self.migrate(source)
            if identity[0] in self.kept:
                return source
            tree_blob_id = source.blob_identifier
        else:
            if source.relative_path in self.kept:
                raise ArqSafetyError("Changed tree in a kept pack")
            tree_blob_id = self.reader.identifier(rewritten)
        key = (tree_blob_id, source.stretch_encryption_key, source.compression_type)
        if key in self._written:
            self._dedup_hits += 1
            return self._written[key]
        if rewritten is None:
            # Relocate the verified ciphertext without compressing or encrypting it again.
            if self.root is None:
                path, offset, length = self._trees.count(source.length)
            else:
                path, offset, length = self._trees.append(self.reader.read(source)[0])
        else:
            raw = compress_arq(rewritten, source.compression_type)
            if self.reader.keyset:
                raw = encrypt_arqo(raw, self.reader.keyset)
            path, offset, length = self._trees.append(raw)
        result = BlobLoc(
            tree_blob_id,
            True,
            False,
            path,
            offset,
            length,
            source.stretch_encryption_key,
            source.compression_type,
        )
        self._written[key] = result
        if self.reader.progress is not None:
            self.reader.progress.trees = len(self._written)
        return result

    def stats(self) -> PackMigrationReport:
        counts = Counter(name.split("/", 3)[2] for name in self.kept)
        kept_bytes = sum(pack.size for pack in self.kept.values())
        return PackMigrationReport(
            max_unused_percent=self.config.max_unused_percent,
            kept_packs=len(self.kept),
            kept_pack_bytes=kept_bytes,
            kept_dead_bytes=sum(pack.dead for pack in self.kept.values()),
            copy_file_range_bytes=self._kernel_bytes,
            buffered_copy_bytes=kept_bytes - self._kernel_bytes if self.root is not None else 0,
            kept_packed_blobs=self._kept_blobs,
            reused_trees=len(self._reused_trees),
            source_pack_files_referenced=len(self.reader.ranges),
            output_blob_packs=self._normal.pack_count + counts["blobpacks"],
            output_large_blob_packs=self._large.pack_count + counts["largeblobpacks"],
            output_tree_packs=self._trees.pack_count + counts["treepacks"],
            migrated_packed_blobs=len(self._migrated) - self._unpacked_count - self._kept_blobs,
            migrated_packed_bytes=self._normal.total_bytes + self._large.total_bytes,
            migrated_unpacked_blobs=self._unpacked_count,
            migrated_unpacked_bytes=self._unpacked_bytes,
            output_trees_written=len(self._written),
            output_tree_bytes=self._trees.total_bytes,
            tree_rewrite_cache_hits=self.tree_rewrite_cache_hits,
            tree_dedup_hits=self._dedup_hits,
        )

    def finalize(self) -> None:
        self.reader.validate_ranges()
        for writer in (self._normal, self._large, self._trees):
            writer.finalize()
        if self.root is not None:
            for name, pack in self.kept.items():
                parts = validate_storage_rel_path(
                    name, self.reader.plan, namespaces=PACK_NAMESPACES
                )
                directory = staged_directory(self.root, parts[:-1])
                with (
                    open_regular_file(
                        self.reader.root.joinpath(*parts),
                        allow_managed_source=self.reader.allow_managed,
                    ) as src,
                    atomic_writer(directory / parts[-1]) as dest,
                ):
                    if file_version(os.fstat(src.fileno())) != self.reader.pack_version(name):
                        raise ArqSafetyError("Source object changed before copy")
                    self._kernel_bytes += _copy_pack(src, dest, pack.size)
                    dest.flush()
                    if os.fstat(dest.fileno()).st_size != pack.size:
                        raise ArqSafetyError("Invalid copied pack size")

    def abort(self) -> None:
        for writer in (self._normal, self._large, self._trees):
            writer.abort()
