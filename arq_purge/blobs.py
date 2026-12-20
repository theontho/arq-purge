"""Run-local physical object validation and raw pack compaction."""

from __future__ import annotations

import os
from array import array
from collections import Counter, OrderedDict
from collections.abc import Callable, Container, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from hashlib import sha256
from itertools import chain, pairwise
from pathlib import Path
from sys import intern
from threading import Lock
from traceback import clear_frames
from types import TracebackType
from typing import BinaryIO, Literal, TypeAlias, cast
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
from .model import BackupConfig, BlobLoc, CompressionType, Node
from .report import PackMigrationReport, PhaseIO, ProgressTracker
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

DEFAULT_JOBS = min(4, os.cpu_count() or 1)
_MAX_PENDING = 32
_MAX_KEPT_WRITERS = 16
_MAX_PENDING_BYTES = 64 * 1024 * 1024
_MAX_DEFERRED = 4096
_MAX_DEFERRED_KEYS = 65536

PhysicalKey: TypeAlias = tuple[str, int, int] | tuple[str]
PackNamespace: TypeAlias = Literal["blobpacks", "largeblobpacks", "treepacks"]


@dataclass(frozen=True, slots=True)
class PackConfig:
    """copy_mode='copy' is the strictly source-immutable default.

    'hardlink' changes source st_nlink/st_ctime and requires a dedicated immutable snapshot.
    With jobs > 1, two unpacked object paths sharing one inode fail closed: both versions
    are recorded at submission, before the first link changes the inode. Arq names
    unpacked objects by blob ID, so this needs an aliased source. jobs=1 reads each
    object after the previous link.
    """

    blob_pack_target_bytes: int = 64 * 1024 * 1024
    large_pack_target_bytes: int = 512 * 1024 * 1024
    tree_pack_target_bytes: int = 64 * 1024 * 1024
    max_arq_restore_offset_or_length: int = 1_000_000_000
    copy_mode: Literal["copy", "hardlink"] = "copy"
    max_unused_percent: int = 10
    max_unused_total: int | None = None

    def __post_init__(self) -> None:
        if type(self.max_unused_percent) is not int or not 0 <= self.max_unused_percent <= 100:
            raise ArqFormatError("Invalid maximum unused percentage")
        if self.max_unused_total is not None and (
            type(self.max_unused_total) is not int or not 0 <= self.max_unused_total <= 100
        ):
            raise ArqFormatError("Invalid maximum total unused percentage")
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
    removed_bytes: int = 0
    shared: frozenset[BlobLoc] = frozenset()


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
        self.bytes_read = 0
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
        raw = _read_range(fd, info, offset, length)
        self.bytes_read += length
        if self.progress is not None:
            self.progress.read(length)
        return raw, info

    def identifier(self, plaintext: bytes) -> str:
        return compute_blob_identifier(
            plaintext,
            self.config.blob_identifier_type,
            self.keyset.blob_id_salt if self.keyset else b"",
        )

    def _unwrap(self, raw: bytes) -> bytes:
        return decrypt_arqo(raw, self.keyset) if self.keyset else raw

    def decode(self, loc: BlobLoc, raw: bytes) -> bytes:
        return self._decode_stored(loc, self._unwrap(raw))

    def _decode_stored(self, loc: BlobLoc, stored: bytes) -> bytes:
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


def _read_range(fd: int, info: os.stat_result, offset: int, length: int) -> bytes:
    raw = os.pread(fd, length, offset)
    if file_version(os.fstat(fd)) != file_version(info):
        raise ArqSafetyError("Source changed during read")
    if len(raw) != length:
        raise ArqFormatError("Truncated blob")
    return raw


@dataclass(slots=True)
class _PendingBlob:
    loc: BlobLoc
    fd: int
    length: int
    info: os.stat_result
    future: Future[tuple[bytes, int]]
    after: list[tuple[Callable[[], None], int]] = field(default_factory=list)


class BlobPipeline:
    """One traversal producer and ordered consumer. Workers own only pinned reads and decode."""

    def __init__(
        self,
        reader: ObjectReader,
        jobs: int,
        known: Container[PhysicalKey],
        consume: Callable[[PhysicalKey, BlobLoc, bytes, os.stat_result, int], None],
    ) -> None:
        if type(jobs) is not int or jobs < 1:
            raise ArqFormatError("Invalid blob worker count")
        self.reader = reader
        self.known = known
        self.consume = consume
        self._limit = min(_MAX_PENDING, 2 * jobs)
        self._pool = ThreadPoolExecutor(max_workers=jobs) if jobs > 1 else None
        self._pending: dict[PhysicalKey, _PendingBlob] = {}
        self._bytes = 0
        self._deferred = self._deferred_keys = 0
        self._large_decode = Lock()

    def _worker(
        self, loc: BlobLoc, fd: int, info: os.stat_result, offset: int, length: int
    ) -> tuple[bytes, int]:
        raw = _read_range(fd, info, offset, length)
        stored = self.reader._unwrap(raw)
        # A tiny compressed object can expand to MAX_BLOB_SIZE. Serialize large
        # LZ4 allocations and gzip (no trustworthy size), including the hash.
        if loc.compression_type == 1 or (
            loc.compression_type == 2 and int.from_bytes(stored[:4], "big") > 4 * 1024 * 1024
        ):
            with self._large_decode:
                try:
                    return raw, len(self.reader._decode_stored(loc, stored))
                except Exception as exc:
                    # Failed futures would otherwise retain expanded plaintext
                    # in traceback locals even after releasing the lock.
                    clear_frames(exc.__traceback__)
                    raise
        return raw, len(self.reader._decode_stored(loc, stored))

    def submit(self, loc: BlobLoc) -> None:
        key = self.reader.claim(loc)
        if key in self.known or key in self._pending:
            return
        if self._pool is None:
            raw, info = self.reader.read(loc)
            self.consume(key, loc, raw, info, len(self.reader.decode(loc, raw)))
            return
        fd, info, offset, length = self.reader._bounds(loc)
        while self._pending and (
            len(self._pending) >= self._limit or self._bytes + length > _MAX_PENDING_BYTES
        ):
            self._drain_one()
        # The reader's LRU can evict the original descriptor during traversal.
        pinned = os.dup(fd)
        try:
            future = self._pool.submit(self._worker, loc, pinned, info, offset, length)
        except BaseException:
            self._pool.shutdown(cancel_futures=True)
            os.close(pinned)
            raise
        self._pending[key] = _PendingBlob(loc, pinned, length, info, future)
        self._bytes += length
        if length > _MAX_PENDING_BYTES:
            self.flush()  # One oversize object alone, subject to the existing format limits.

    def submit_node(self, node: Node) -> None:
        for loc in node.data_blob_locs:
            self.submit(loc)
        if node.acl_blob_loc is not None:
            self.submit(node.acl_blob_loc)
        for loc in node.xattrs_blob_locs:
            self.submit(loc)

    def after(self, callback: Callable[[], None], keys: int = 0) -> None:
        """Run callback on this thread once every blob submitted so far has been consumed.

        keys counts the physical keys the callback retains, bounded beside the callback count.
        """
        if not self._pending:
            callback()
            return
        # Consumption is FIFO, so the newest pending blob is consumed last.
        next(reversed(self._pending.values())).after.append((callback, keys))
        self._deferred += 1
        self._deferred_keys += keys
        while self._deferred > _MAX_DEFERRED or self._deferred_keys > _MAX_DEFERRED_KEYS:
            self._drain_one()

    def _drain_one(self) -> None:
        key, pending = next(iter(self._pending.items()))
        raw, decoded_size = pending.future.result()
        del self._pending[key]
        os.close(pending.fd)
        self._bytes -= pending.length
        self._deferred -= len(pending.after)
        self._deferred_keys -= sum(keys for _, keys in pending.after)
        self.reader.bytes_read += pending.length
        if self.reader.progress is not None:
            self.reader.progress.read(pending.length)
        self.consume(key, pending.loc, raw, pending.info, decoded_size)
        for callback, _ in pending.after:
            callback()

    def flush(self) -> None:
        while self._pending:
            self._drain_one()

    def __enter__(self) -> BlobPipeline:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            if exc_type is None:
                self.flush()
        finally:
            if self._pool is not None:
                self._pool.shutdown(cancel_futures=True)
            while self._pending:
                os.close(self._pending.popitem()[1].fd)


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
        chunk = os.read(source.fileno(), min(remaining, 1024 * 1024))
        if not chunk:
            raise ArqSafetyError("Truncated source pack during copy")
        target.write(chunk)
        remaining -= len(chunk)
    return copied


@dataclass(slots=True)
class KeptPackProof:
    """Run-local evidence only. Claims from planning are NOT authenticated blobs.

    Parallel columns hold one entry per authenticated blob: its descriptor fields
    other than the pack name, its decoded size and the SHA-256 of its stored bytes.
    Columns are kept instead of BlobLoc objects to bound memory for many kept blobs.
    check_copy drops the digests; verification rebuilds each descriptor exactly.
    """

    source_version: tuple[int, ...]
    offsets: array[int] = field(default_factory=lambda: array("q"))
    lengths: array[int] = field(default_factory=lambda: array("q"))
    sizes: array[int] = field(default_factory=lambda: array("q"))
    blob_ids: list[str] = field(default_factory=list)
    flags: bytearray = field(default_factory=bytearray)
    digests: bytearray = field(default_factory=bytearray)
    identity: tuple[int, ...] = ()
    staged_version: tuple[int, ...] = ()

    def add(self, name: str, loc: BlobLoc, size: int, raw: bytes) -> None:
        flags = loc.is_large_pack | loc.stretch_encryption_key << 1 | loc.compression_type << 2
        if not 0 <= flags <= 0xFF or (
            _kept_descriptor(name, loc.blob_identifier, flags, loc.offset, loc.length) != loc
        ):
            raise ArqSafetyError("Kept blob descriptor cannot be recorded exactly")
        self.offsets.append(loc.offset)
        self.lengths.append(loc.length)
        self.sizes.append(size)
        self.blob_ids.append(loc.blob_identifier)
        self.flags.append(flags)
        self.digests += sha256(raw).digest()

    def sort_by_offset(self) -> None:
        if all(a <= b for a, b in pairwise(self.offsets)):
            return
        order = sorted(range(len(self.offsets)), key=self.offsets.__getitem__)
        self.offsets = array("q", (self.offsets[i] for i in order))
        self.lengths = array("q", (self.lengths[i] for i in order))
        self.sizes = array("q", (self.sizes[i] for i in order))
        self.blob_ids = [self.blob_ids[i] for i in order]
        self.flags = bytearray(self.flags[i] for i in order)
        digests = bytearray(len(self.digests))
        for target, i in enumerate(order):
            digests[32 * target : 32 * target + 32] = self.digests[32 * i : 32 * i + 32]
        self.digests = digests

    def descriptors(self, name: str) -> Iterator[tuple[BlobLoc, int]]:
        """Rebuild each authenticated descriptor with its decoded size."""
        for blob_id, flags, offset, length, size in zip(
            self.blob_ids, self.flags, self.offsets, self.lengths, self.sizes, strict=True
        ):
            yield _kept_descriptor(name, blob_id, flags, offset, length), size

    def drop_descriptors(self) -> None:
        """Keep only the file versions, which publication rechecks."""
        self.offsets, self.lengths, self.sizes = array("q"), array("q"), array("q")
        self.blob_ids, self.flags, self.digests = [], bytearray(), bytearray()

    def check_copy(self, source: ObjectReader, root: Path, name: str, io: PhaseIO) -> None:
        """Read back every staged byte. Compare trees and gaps directly, data by hash."""
        if len(self.digests) != 32 * len(self.offsets):
            raise ArqSafetyError("Kept pack proof has no digests")
        with (
            open_regular_file(
                source.root / name[1:], allow_managed_source=source.allow_managed
            ) as src,
            open_regular_file(root / name[1:]) as dest,
        ):
            version = file_version(os.fstat(dest.fileno()))
            if (
                version[:3] != self.identity
                or version[2] != self.source_version[2]
                or file_version(os.fstat(src.fileno())) != self.source_version
            ):
                raise ArqSafetyError("Kept pack changed before comparison")

            pos = 0

            def compare_until(end: int, digest: bytes | None = None) -> None:
                nonlocal pos
                if pos == end:
                    return
                if not pos <= end <= version[2]:
                    raise ArqSafetyError("Invalid kept pack range")
                if digest is None:
                    src.seek(pos)
                hasher = sha256()
                while pos < end:
                    chunk = dest.read(min(1024 * 1024, end - pos))
                    if not chunk:
                        raise ArqSafetyError("Truncated staged pack")
                    io.bytes_read += len(chunk)
                    if digest is None:
                        if src.read(len(chunk)) != chunk:
                            raise ArqSafetyError("Kept pack differs from source")
                        io.bytes_read += len(chunk)
                    else:
                        hasher.update(chunk)
                    pos += len(chunk)
                if digest is not None and hasher.digest() != digest:
                    raise ArqSafetyError("Kept pack differs from authenticated bytes")

            empty = sha256(b"").digest()
            for index, (offset, length) in enumerate(zip(self.offsets, self.lengths, strict=True)):
                digest = bytes(self.digests[32 * index : 32 * index + 32])
                if length:
                    compare_until(offset)
                    compare_until(offset + length, digest)
                elif offset > version[2] or digest != empty:
                    raise ArqSafetyError("Invalid empty kept blob")
            compare_until(version[2])
        # Verification needs only the descriptors and decoded sizes.
        self.digests = bytearray()
        self.staged_version = version


def _kept_descriptor(name: str, blob_id: str, flags: int, offset: int, length: int) -> BlobLoc:
    return BlobLoc(
        blob_id,
        True,
        bool(flags & 1),
        name,
        offset,
        length,
        bool(flags & 2),
        cast(CompressionType, flags >> 2),
    )


@dataclass(slots=True)
class _KeptWriter:
    stack: ExitStack
    stream: BinaryIO
    written: int = 0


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
        self.proofs: dict[str, KeptPackProof] = {}
        self.copy_io = PhaseIO()
        self._kept_writers: dict[str, _KeptWriter] = {}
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

    def pipeline(self, jobs: int) -> BlobPipeline:
        return BlobPipeline(self.reader, jobs, self._migrated, self._store)

    def migrate(self, loc: BlobLoc) -> BlobLoc:
        return self.migrate_with_size(loc)[0]

    def migrate_with_size(self, loc: BlobLoc) -> tuple[BlobLoc, int]:
        key = self.reader.claim(loc)
        if key not in self._migrated:
            if self.read_data:
                raw, info = self.reader.read(loc)
                self._store(key, loc, raw, info, len(self.reader.decode(loc, raw)))
            else:
                self._store(key, loc, None, None, 0)
        previous, length = self._migrated[key]
        return (previous if loc.is_packed else loc), length

    def _store(
        self,
        key: PhysicalKey,
        loc: BlobLoc,
        raw: bytes | None,
        info: os.stat_result | None,
        decoded_size: int,
    ) -> None:
        size = self.reader.checked_length(loc) if raw is None else len(raw)
        if raw is not None and self.reader.keyset is None and is_arqo_encrypted(raw):
            self.warnings.add("Unencrypted object begins with ARQO; magic-based readers may fail")
        if key[0] in self.kept:
            result = loc
            self._kept_blobs += 1
            if self.root is not None:
                assert raw is not None
                self._stage_kept_blob(key[0], self.reader.claims[key], raw, decoded_size)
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
                assert info is not None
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
            max_unused_total=self.config.max_unused_total,
            kept_removed_bytes=sum(pack.removed_bytes for pack in self.kept.values()),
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

    def _open_kept(self, name: str) -> _KeptWriter:
        assert self.root is not None
        parts = validate_storage_rel_path(name, self.reader.plan, namespaces=PACK_NAMESPACES)
        directory = staged_directory(self.root, parts[:-1])
        stack = ExitStack()
        writer = _KeptWriter(stack, stack.enter_context(atomic_writer(directory / parts[-1])))
        self._kept_writers[name] = writer
        return writer

    def _stage_kept_blob(self, name: str, loc: BlobLoc, raw: bytes, size: int) -> None:
        # The ordered consumer already has the authenticated ciphertext. Write it
        # at its original offset rather than reading the source a second time.
        proof = self.proofs.get(name)
        if proof is None:
            proof = self.proofs[name] = KeptPackProof(self.reader.pack_version(name))
            # Bound open temporary files when traversal interleaves many packs.
            # Overflow packs use the ordinary whole-file copy at finalize.
            if len(self._kept_writers) < _MAX_KEPT_WRITERS:
                self._open_kept(name)
        proof.add(name, loc, size, raw)
        writer = self._kept_writers.get(name)
        if writer is not None:
            if writer.stream.tell() != loc.offset:
                writer.stream.seek(loc.offset)
            writer.stream.write(raw)
            writer.written += len(raw)
            pack = self.kept[name]
            if writer.written == pack.size - pack.dead:
                self._finish_kept(name, pack, proof)

    def _finish_kept(self, name: str, pack: KeptPack, proof: KeptPackProof) -> None:
        proof.sort_by_offset()
        writer = self._kept_writers.get(name)
        # Fill only the complement of already-written ranges, including gaps,
        # removed bytes and trees. A deferred pack has no written ranges.
        ranges: Iterator[tuple[int, int]] = (
            (offset, offset + length)
            for offset, length in zip(proof.offsets, proof.lengths, strict=True)
            if length
        )
        if writer is None:
            writer = self._open_kept(name)
            ranges = iter(())
        dest = writer.stream
        with open_regular_file(
            self.reader.root / name[1:], allow_managed_source=self.reader.allow_managed
        ) as src:
            if (
                file_version(os.fstat(src.fileno())) != proof.source_version
                or proof.source_version[2] != pack.size
            ):
                raise ArqSafetyError("Source object changed before copy")
            pos = 0
            for start, end in chain(ranges, [(pack.size, pack.size)]):
                if start < pos:
                    raise ArqSafetyError("Overlapping kept pack ranges")
                if start > pos:
                    os.lseek(src.fileno(), pos, os.SEEK_SET)
                    dest.seek(pos)
                    dest.flush()
                    self._kernel_bytes += _copy_pack(src, dest, start - pos)
                    self.copy_io.bytes_read += start - pos
                pos = end
            dest.flush()
            proof.identity = file_version(os.fstat(dest.fileno()))[:3]
            if proof.identity[2] != pack.size:
                raise ArqSafetyError("Invalid copied pack size")
        writer.stack.close()
        del self._kept_writers[name]
        self.copy_io.bytes_written += pack.size

    def finalize(self) -> None:
        self.reader.validate_ranges()
        for writer in (self._normal, self._large, self._trees):
            writer.finalize()
        if self.root is not None:
            for name, pack in self.kept.items():
                proof = self.proofs.get(name)
                if proof is None:
                    proof = self.proofs[name] = KeptPackProof(self.reader.pack_version(name))
                if not proof.identity:
                    self._finish_kept(name, pack, proof)

    def abort(self) -> None:
        for writer in (self._normal, self._large, self._trees):
            writer.abort()
        failure = ArqSafetyError("Aborting kept pack copy")
        for kept in self._kept_writers.values():
            kept.stack.__exit__(type(failure), failure, None)
