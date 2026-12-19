"""Ordered, bounded data-blob migration and verification."""

import os
from collections import defaultdict
from contextlib import closing
from functools import partial
from hashlib import sha256
from itertools import count
from pathlib import Path
from threading import Event, Lock, current_thread, main_thread
from time import sleep
from uuid import UUID

import pytest

from arq_purge import blobs, crypto
from arq_purge.blobs import BlobPipeline, ObjectReader, PackConfig, PhysicalKey
from arq_purge.cli import main
from arq_purge.errors import ArqFormatError, ArqSafetyError, ArqVerificationError
from arq_purge.format import compress_arq
from arq_purge.model import BackupConfig, BlobLoc, CompressionType
from arq_purge.rewriter import RewriteOptions, rewrite_backup_set
from arq_purge.rules import RuleSet
from arq_purge.synthetic import (
    BuiltSyntheticBackup,
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
)
from arq_purge.verify import verify_backup_set

RULES = RuleSet.from_patterns(["remove"])
KINDS = ("blobpacks", "largeblobpacks", "standardobjects")


def _large(*fills: int) -> SyntheticFileSpec:
    # 2000 stored bytes plus ARQO overhead: three chunks fit LARGE_PACK, a fourth does not.
    return SyntheticFileSpec(
        tuple(bytes([fill]) * 2000 for fill in fills), storage="largeblobpack", compression=0
    )


LARGE_PACK = PackConfig(large_pack_target_bytes=7000)


def _source(path: Path) -> BuiltSyntheticBackup:
    shared = SyntheticFileSpec((b"first", b"second", b"first"), acl=b"acl", xattrs=(b"xattr",))
    root = SyntheticDirSpec(
        (
            ("shared", shared),
            (
                "dir",
                SyntheticDirSpec(
                    (("again", shared), ("gzip", SyntheticFileSpec(b"gzip", compression=1)))
                ),
            ),
            *((str(i), SyntheticFileSpec(bytes([i]) * 256)) for i in range(20)),
            ("unpacked", SyntheticFileSpec((b"object", b"object2"), storage="standardobjects")),
            # The removed chunk makes the first large pack migrate; the second is kept.
            ("large", _large(1, 2)),
            (
                "remove",
                SyntheticDirSpec((("small", SyntheticFileSpec(b"removed")), ("large", _large(3)))),
            ),
            ("kept", _large(4, 5)),
        )
    )
    folder = SyntheticFolderSpec(
        "base", "/base", "base", (SyntheticSnapshotSpec(1700000000, root),)
    )
    return build_synthetic_backup(path, SyntheticBackupSpec((folder,), pack_config=LARGE_PACK))


def _open_fds() -> int:
    return len(os.listdir("/dev/fd"))


def test_ordered_encrypted_rewrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "source")
    original = ObjectReader._decode_stored
    submit = BlobPipeline.submit
    kept: set[str] = set()

    def kind(loc: BlobLoc) -> str | None:
        path = loc.relative_path or ""
        if loc.is_packed and path in kept:
            return "kept"
        return next((name for name in KINDS if f"/{name}/" in path), None)

    def run(jobs: int) -> tuple[dict[Path, bytes], bytes]:
        out = tmp_path / str(jobs)
        # Replay just the two sources of output randomness. No normalization:
        # compare even tree ciphertext, UUID shards, records and manifest bytes.
        identifiers = count(1)
        entropy = count(1)

        class Replay:
            @staticmethod
            def token_bytes(size: int) -> bytes:
                return sha256(str(next(entropy)).encode()).digest()[:size]

        monkeypatch.setattr(blobs, "uuid4", lambda: UUID(int=next(identifiers)))
        monkeypatch.setattr(crypto, "secrets", Replay)
        # (phase is the rewrite, kind) -> first submitted key, and the event set
        # once the future of a later submitted blob of that kind has completed.
        first: dict[tuple[bool, str], PhysicalKey] = {}
        later: defaultdict[tuple[bool, str], Event] = defaultdict(Event)

        def record(pipeline: BlobPipeline, loc: BlobLoc) -> None:
            key = pipeline.reader.claim(loc)
            name = kind(loc)
            new = name is not None and key not in pipeline.known and key not in pipeline._pending
            phase = (pipeline.reader.root == source.root, name or "")
            if new:
                first.setdefault(phase, key)
            submit(pipeline, loc)
            if new and jobs > 1 and first[phase] != key:
                pipeline._pending[key].future.add_done_callback(lambda _: later[phase].set())

        def decode(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
            name = kind(loc)
            if name is not None:
                if jobs == 1:
                    assert current_thread() is main_thread()
                else:
                    assert current_thread() is not main_thread()
                    # Force a later blob of every kind to complete first, in both phases.
                    phase = (reader.root == source.root, name)
                    key = (
                        (loc.relative_path, loc.offset, loc.length)
                        if loc.is_packed
                        else (loc.relative_path,)
                    )
                    if first.get(phase) == key:
                        assert later[phase].wait(timeout=5)
            return original(reader, loc, stored)

        monkeypatch.setattr(BlobPipeline, "submit", record)
        monkeypatch.setattr(ObjectReader, "_decode_stored", decode)
        manifest = rewrite_backup_set(
            source.root,
            source.plan_uuid,
            RULES,
            output_root=out,
            password=source.password,
            options=RewriteOptions(
                dry_run=False, jobs=jobs, pack_config=PackConfig(blob_pack_target_bytes=512)
            ),
        )
        assert manifest.pack_migration.output_blob_packs > 1
        assert manifest.pack_migration.kept_packs == 1
        assert manifest.pack_migration.output_large_blob_packs == 2
        if jobs > 1:
            assert set(first) == {
                (phase, name) for phase in (True, False) for name in (*KINDS, "kept")
            }
            assert all(later[phase].is_set() for phase in first)
        return {
            p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()
        }, manifest.to_json_str().encode()

    sequential = run(1)
    kept.update(
        "/" + path.as_posix()
        for path in sequential[0]
        if path.suffix == ".pack" and (source.root / path).exists()
    )
    assert len(kept) == 1
    assert sequential == run(4)


@pytest.mark.parametrize("phase", ["rewrite", "verify"])
def test_worker_error_aborts_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    source = _source(tmp_path / "source")
    original = ObjectReader._decode_stored

    def fail(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
        if (
            (reader.root == source.root) == (phase == "rewrite")
            and loc.relative_path
            and "/standardobjects/" in loc.relative_path
        ):
            assert current_thread() is not main_thread()
            raise ArqFormatError("worker failed")
        return original(reader, loc, stored)

    monkeypatch.setattr(ObjectReader, "_decode_stored", fail)
    fds = _open_fds()
    with pytest.raises(
        ArqFormatError if phase == "rewrite" else ArqVerificationError, match="worker failed"
    ):
        rewrite_backup_set(
            source.root,
            source.plan_uuid,
            RULES,
            output_root=tmp_path / "out",
            password=source.password,
            options=RewriteOptions(dry_run=False, jobs=2),
        )
    # Pinned descriptors of the failed and still pending blobs are all closed.
    assert _open_fds() == fds
    assert list(tmp_path.iterdir()) == [source.root]
    if phase == "rewrite":
        report = verify_backup_set(source.root, source.plan_uuid, password=source.password, jobs=2)
        assert not report.passed
        assert "worker failed" in report.errors
        assert _open_fds() == fds


def test_pending_blob_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(blobs, "_MAX_PENDING_BYTES", 8)
    config = BackupConfig("name", "machine", False, 2)
    directory = tmp_path / "plan/standardobjects"
    directory.mkdir(parents=True)
    completed: list[PhysicalKey] = []

    def consume(
        key: PhysicalKey, loc: BlobLoc, raw: bytes, info: os.stat_result, size: int
    ) -> None:
        assert size == len(raw)
        completed.append(key)

    with (
        closing(ObjectReader(tmp_path, "plan", config, None)) as reader,
        BlobPipeline(reader, 2, completed, consume) as pipeline,
    ):
        for i, (length, drained) in enumerate(
            [(1, 0), (1, 0), (1, 0), (1, 0), (1, 1), (6, 3), (9, 7)]
        ):
            data = bytes([i]) * length
            (directory / str(i)).write_bytes(data)
            # Unpacked sizes must come from fstat, not the wire descriptor.
            loc = BlobLoc(
                reader.identifier(data), False, False, f"/plan/standardobjects/{i}", 0, 0, False, 0
            )
            pipeline.submit(loc)
            pipeline.submit(loc)
            assert len(completed) == drained
    assert completed == [(f"/plan/standardobjects/{i}",) for i in range(7)]


def _unpacked_reader(path: Path) -> ObjectReader:
    (path / "plan/standardobjects").mkdir(parents=True)
    return ObjectReader(path, "plan", BackupConfig("name", "machine", False, 2), None)


def _unpacked(
    reader: ObjectReader, name: str, data: bytes, compression: CompressionType
) -> BlobLoc:
    (reader.root / "plan/standardobjects" / name).write_bytes(compress_arq(data, compression))
    return BlobLoc(
        reader.identifier(data),
        False,
        False,
        f"/plan/standardobjects/{name}",
        0,
        0,
        False,
        compression,
    )


def test_cancelled_blobs_close_pinned_fds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = ObjectReader._decode_stored
    started: list[str] = []
    running = Event()
    release = Event()

    def block(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
        started.append(loc.relative_path or "")
        if len(started) == 2:
            running.set()
        assert release.wait(timeout=5)
        return original(reader, loc, stored)

    def consume(
        key: PhysicalKey, loc: BlobLoc, raw: bytes, info: os.stat_result, size: int
    ) -> None:
        raise AssertionError("cancelled pipeline consumed a blob")

    monkeypatch.setattr(ObjectReader, "_decode_stored", block)
    fds = _open_fds()
    with closing(_unpacked_reader(tmp_path)) as reader:
        locs = [_unpacked(reader, str(i), bytes([i]), 0) for i in range(4)]
        pipeline = BlobPipeline(reader, 2, set(), consume)
        assert pipeline._pool is not None
        shutdown = pipeline._pool.shutdown

        def cancel_then_release(wait: bool = True, *, cancel_futures: bool = False) -> None:
            shutdown(wait=False, cancel_futures=cancel_futures)
            release.set()
            shutdown(wait=wait)

        def interrupt() -> None:
            with pipeline:
                for loc in locs:
                    pipeline.submit(loc)
                assert running.wait(timeout=5)
                assert _open_fds() > fds
                raise KeyboardInterrupt

        monkeypatch.setattr(pipeline._pool, "shutdown", cancel_then_release)
        with pytest.raises(KeyboardInterrupt):
            interrupt()
        # Two blobs were running; the two queued behind them were cancelled.
        assert sorted(started) == ["/plan/standardobjects/0", "/plan/standardobjects/1"]
    assert _open_fds() == fds


def test_large_decodes_serialized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = ObjectReader._decode_stored
    guard = Lock()
    active = peak = 0
    small_decoded = Event()

    def track(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
        nonlocal active, peak
        if (loc.relative_path or "").endswith("small-lz4"):
            small_decoded.set()
            return original(reader, loc, stored)
        with guard:
            active += 1
            peak = max(peak, active)
        try:
            # Small LZ4 decodes proceed while a serialized decode holds the lock.
            assert small_decoded.wait(timeout=5)
            sleep(0.02)
            return original(reader, loc, stored)
        finally:
            with guard:
                active -= 1

    sizes: dict[PhysicalKey, int] = {}

    def consume(
        key: PhysicalKey, loc: BlobLoc, raw: bytes, info: os.stat_result, size: int
    ) -> None:
        sizes[key] = size

    monkeypatch.setattr(ObjectReader, "_decode_stored", track)
    large = 4 * 1024 * 1024 + 1
    blobs_in_order: list[tuple[str, bytes, CompressionType]] = [
        ("gzip-0", b"gzip", 1),
        ("small-lz4", b"small", 2),
        ("large-lz4-0", bytes(large), 2),
        ("gzip-1", bytes(large), 1),
        ("large-lz4-1", b"\x01" * large, 2),
    ]
    with (
        closing(_unpacked_reader(tmp_path)) as reader,
        BlobPipeline(reader, 4, sizes, consume) as pipeline,
    ):
        for name, data, compression in blobs_in_order:
            pipeline.submit(_unpacked(reader, name, data, compression))
    assert peak == 1
    assert list(sizes.values()) == [len(data) for _, data, _ in blobs_in_order]


def test_after_waits_for_earlier_blobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(blobs, "_MAX_DEFERRED", 2)
    events: list[object] = []

    def consume(
        key: PhysicalKey, loc: BlobLoc, raw: bytes, info: os.stat_result, size: int
    ) -> None:
        events.append(key)

    with (
        closing(_unpacked_reader(tmp_path)) as reader,
        BlobPipeline(reader, 2, set(), consume) as pipeline,
    ):
        pipeline.after(partial(events.append, "idle"))
        assert events == ["idle"]
        for i, name in enumerate("ab"):
            pipeline.submit(_unpacked(reader, str(i), bytes([i]), 0))
            pipeline.after(partial(events.append, name))
        assert events == ["idle"]
        # A third deferred callback exceeds the cap and drains the oldest blob.
        pipeline.after(partial(events.append, "c"))
        assert events == ["idle", ("/plan/standardobjects/0",), "a"]
    assert events == [
        "idle",
        ("/plan/standardobjects/0",),
        "a",
        ("/plan/standardobjects/1",),
        "b",
        "c",
    ]


def test_verify_window_spans_trees(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def chain(depth: int) -> SyntheticDirSpec:
        file = ("file", SyntheticFileSpec(bytes([depth]) * 64))
        # Subdirectory first: the deepest file is submitted first.
        return SyntheticDirSpec((("sub", chain(depth - 1)), file) if depth else (file,))

    folder = SyntheticFolderSpec(
        "base", "/base", "base", (SyntheticSnapshotSpec(1700000000, chain(5)),)
    )
    source = build_synthetic_backup(tmp_path / "source", SyntheticBackupSpec((folder,)))
    original = ObjectReader._decode_stored
    later = Event()

    def decode(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
        if loc.relative_path and "/blobpacks/" in loc.relative_path:
            # A flush per tree would wait on the deepest file before submitting the next.
            if loc.offset == 0:
                assert later.wait(timeout=5)
            else:
                later.set()
        return original(reader, loc, stored)

    monkeypatch.setattr(ObjectReader, "_decode_stored", decode)
    report = verify_backup_set(source.root, source.plan_uuid, password=source.password, jobs=2)
    assert report.passed, report.errors
    assert later.is_set()


def test_change_during_worker_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "source")
    (pack,) = (source.root / source.plan_uuid / "blobpacks").rglob("*.pack")
    inode = pack.stat().st_ino
    pread = os.pread

    def mutate(fd: int, length: int, offset: int) -> bytes:
        data = pread(fd, length, offset)
        if current_thread() is not main_thread() and os.fstat(fd).st_ino == inode and offset == 0:
            with pack.open("ab") as stream:
                stream.write(b"changed")
        return data

    monkeypatch.setattr(os, "pread", mutate)
    with pytest.raises(ArqSafetyError, match="changed"):
        rewrite_backup_set(
            source.root,
            source.plan_uuid,
            RULES,
            output_root=tmp_path / "out",
            password=source.password,
            options=RewriteOptions(dry_run=False, jobs=2),
        )
    assert list(tmp_path.iterdir()) == [source.root]


@pytest.mark.parametrize("command", ["rewrite", "verify", "check-fresh"])
def test_invalid_jobs(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([command, "--jobs", "0"]) == 2
    assert "--jobs must be positive" in capsys.readouterr().err
