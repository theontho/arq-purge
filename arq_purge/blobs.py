"""Run-local physical object validation and raw pack compaction."""

from __future__ import annotations

import os
from collections import OrderedDict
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

    def __post_init__(self) -> None:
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
            return self._migrated[key]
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
        if loc.is_packed:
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
            result = replace(loc, offset=0, length=size)
        self._migrated[key] = (result, decoded_size)
        if self.reader.progress is not None:
            self.reader.progress.blobs = len(self._migrated)
        return result, decoded_size

    def write_tree(
        self,
        tree_plaintext: bytes,
        tree_blob_id: str,
        *,
        stretch_encryption_key: bool,
        compression_type: CompressionType = 2,
    ) -> BlobLoc:
        """stretch_encryption_key is copied from the source tree location (always true in
        real Arq 7 sets); arq_restore ignores it but the Arq app may not."""
        key = (tree_blob_id, stretch_encryption_key, compression_type)
        if key in self._written:
            self._dedup_hits += 1
            return self._written[key]
        raw = compress_arq(tree_plaintext, compression_type)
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
            stretch_encryption_key,
            compression_type,
        )
        self._written[key] = result
        if self.reader.progress is not None:
            self.reader.progress.trees = len(self._written)
        return result

    def stats(self) -> PackMigrationReport:
        return PackMigrationReport(
            source_pack_files_referenced=len(self.reader.ranges),
            output_blob_packs=self._normal.pack_count,
            output_large_blob_packs=self._large.pack_count,
            output_tree_packs=self._trees.pack_count,
            migrated_packed_blobs=len(self._migrated) - self._unpacked_count,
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

    def abort(self) -> None:
        for writer in (self._normal, self._large, self._trees):
            writer.abort()
