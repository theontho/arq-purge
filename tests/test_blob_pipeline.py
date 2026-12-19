"""Ordered, bounded data-blob migration and verification."""

import os
from contextlib import closing
from hashlib import sha256
from itertools import count
from pathlib import Path
from threading import Event, current_thread, main_thread
from uuid import UUID

import pytest

from arq_purge import blobs, crypto
from arq_purge.blobs import BlobPipeline, ObjectReader, PackConfig, PhysicalKey
from arq_purge.cli import main
from arq_purge.errors import ArqFormatError, ArqSafetyError, ArqVerificationError
from arq_purge.model import BackupConfig, BlobLoc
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
            ("unpacked", SyntheticFileSpec(b"object", storage="standardobjects")),
            ("kept", SyntheticFileSpec(b"large", storage="largeblobpack")),
            ("remove", SyntheticFileSpec(b"removed")),
        )
    )
    folder = SyntheticFolderSpec(
        "base", "/base", "base", (SyntheticSnapshotSpec(1700000000, root),)
    )
    return build_synthetic_backup(path, SyntheticBackupSpec((folder,)))


def test_ordered_encrypted_rewrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(tmp_path / "source")
    original = ObjectReader._decode_stored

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
        later = {True: Event(), False: Event()}

        def decode(reader: ObjectReader, loc: BlobLoc, stored: bytes) -> bytes:
            if loc.relative_path and "/blobpacks/" in loc.relative_path:
                if jobs == 1:
                    assert current_thread() is main_thread()
                else:
                    assert current_thread() is not main_thread()
                    # Force later blobs ahead of the first, in both phases.
                    ready = later[reader.root == source.root]
                    if loc.offset == 0:
                        assert ready.wait(timeout=5)
                    else:
                        plaintext = original(reader, loc, stored)
                        ready.set()
                        return plaintext
            return original(reader, loc, stored)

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
        if jobs > 1:
            assert all(event.is_set() for event in later.values())
        return {
            p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()
        }, manifest.to_json_str().encode()

    assert run(1) == run(4)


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
    assert list(tmp_path.iterdir()) == [source.root]
    if phase == "rewrite":
        report = verify_backup_set(source.root, source.plan_uuid, password=source.password, jobs=2)
        assert not report.passed
        assert "worker failed" in report.errors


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
