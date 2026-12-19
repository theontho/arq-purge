"""Oracle integration tests exercising the REAL official arq_restore binary on synthetic sets."""

from __future__ import annotations

import errno
import os
import pty
import secrets
import select
import shutil
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from arq_purge.rewriter import RewriteOptions, rewrite_backup_set
from arq_purge.rules import RuleSet
from arq_purge.synthetic import (
    MAIN_FOLDER_UUID,
    SNAPSHOT_2022_TS,
    STRAY_DMG_FOLDER_UUID,
    build_realistic_bloat_dataset,
)

ARQ_RESTORE_BIN = Path("/tmp/arq_restore_build/Release/arq_restore")  # noqa: S108

ORACLE_BLOAT_PATTERNS: tuple[str, ...] = (
    "/Applications/*.app",
    "/opt/homebrew",
    "**/HUAQ24HBR6.dev.orbstack",
    "/Users/mac/src/*/out",
    "wt-*",
    ".venv*",
    "node_modules",
    ".cache",
    "/Users/mac/Library/pnpm",
    "/Users/mac/Library/Daemon Containers",
)


def _run_arq_restore(
    args: Sequence[str],
    *,
    env: dict[str, str],
    cwd: Path,
    password: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, str]:
    """Run arq_restore attached to a PTY so tcgetattr() password prompts succeed."""
    master_fd, slave_fd = pty.openpty()
    chunks: list[bytes] = []
    sent_password = False
    deadline = time.monotonic() + timeout
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [str(ARQ_RESTORE_BIN), *args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            cwd=cwd,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"arq_restore timed out: {args}")
            ready, _, _ = select.select([master_fd], [], [], min(0.2, remaining))
            if ready:
                try:
                    data = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                chunks.append(data)
                if (
                    password is not None
                    and not sent_password
                    and b"enter encryption password:" in b"".join(chunks)
                ):
                    os.write(master_fd, (password + "\n").encode("utf-8"))
                    sent_password = True
            elif proc.poll() is not None:
                # Drain any remaining buffered bytes after process exit.
                while True:
                    drain_ready, _, _ = select.select([master_fd], [], [], 0.05)
                    if not drain_ready:
                        break
                    try:
                        tail = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not tail:
                        break
                    chunks.append(tail)
                break

        returncode = proc.wait(timeout=max(1.0, deadline - time.monotonic()))
        return returncode, b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()


def _collect_restored_tree(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[path.relative_to(root).as_posix()] = path.read_bytes()
    return result


@pytest.mark.skipif(
    os.environ.get("ARQ_PURGE_RUN_ORACLE") != "1" or not ARQ_RESTORE_BIN.is_file(),
    reason="Requires explicit ARQ_PURGE_RUN_ORACLE=1 and the official arq_restore binary",
)
def test_official_arq_restore_latest_and_historical_2022(tmp_path: Path) -> None:
    """Run only in an isolated disposable environment with ARQ_PURGE_RUN_ORACLE=1.

    arq_restore uses the macOS Keychain and Library; HOME overrides do not isolate them.
    """
    password = "oracle-synthetic-password"
    source = tmp_path / "source"
    rewritten = tmp_path / "rewritten"
    rewritten_2022_only = tmp_path / "rewritten_2022_only"
    fake_home = tmp_path / "fake_home"
    restore_2026_dir = tmp_path / "restore_2026"
    restore_2022_dir = tmp_path / "restore_2022"
    fake_home.mkdir()
    restore_2026_dir.mkdir()
    restore_2022_dir.mkdir()

    env = {
        "HOME": str(fake_home),
        "CFFIXED_USER_HOME": str(fake_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "USER": os.environ.get("USER", "mac"),
    }

    # 1. Build realistic encrypted Tree v3 multi-snapshot synthetic dataset.
    built = build_realistic_bloat_dataset(source, password=password, tree_version=3)
    rules = RuleSet.from_patterns(
        ORACLE_BLOAT_PATTERNS,
        drop_folder_uuids=[STRAY_DMG_FOLDER_UUID],
    )

    # 2. Rewrite with arq_purge into fresh output root.
    manifest = rewrite_backup_set(
        source,
        built.plan_uuid,
        rules,
        output_root=rewritten,
        password=password,
        options=RewriteOptions(dry_run=False),
    )
    assert manifest.verification is not None
    assert manifest.verification.passed

    nick_latest = f"arq-purge-test-{secrets.token_hex(6)}"
    nick_2022 = f"arq-purge-test-{secrets.token_hex(6)}"
    registered: list[str] = []

    try:
        # 3. Register rewritten output root in official arq_restore and inspect it.
        rc, out = _run_arq_restore(
            ["addtarget", nick_latest, "local", str(rewritten)],
            env=env,
            cwd=tmp_path,
        )
        assert rc == 0, f"addtarget failed: {out}"
        registered.append(nick_latest)

        rc, out = _run_arq_restore(
            ["listcomputers", nick_latest],
            env=env,
            cwd=tmp_path,
        )
        assert rc == 0, f"listcomputers failed: {out}"
        assert built.plan_uuid in out
        assert "(encrypted)" in out

        rc, out = _run_arq_restore(
            ["listfolders", nick_latest, built.plan_uuid],
            env=env,
            cwd=tmp_path,
            password=password,
        )
        assert rc == 0, f"listfolders failed: {out}"
        assert MAIN_FOLDER_UUID in out
        assert STRAY_DMG_FOLDER_UUID not in out

        rc, out = _run_arq_restore(
            ["listtree", nick_latest, built.plan_uuid, MAIN_FOLDER_UUID],
            env=env,
            cwd=tmp_path,
            password=password,
        )
        assert rc == 0, f"listtree failed: {out}"
        assert "/Users/mac/src/myrepo/main.py" in out
        assert "/Users/mac/Pictures/family.jpg" in out
        assert "Xcode-15.app" not in out
        assert "node_modules" not in out
        assert "HUAQ24HBR6.dev.orbstack" not in out
        assert "model.bin" not in out

        # 4. Restore latest (2026) snapshot with official arq_restore binary.
        rc, out = _run_arq_restore(
            ["restore", nick_latest, built.plan_uuid, MAIN_FOLDER_UUID],
            env=env,
            cwd=restore_2026_dir,
            password=password,
        )
        assert rc == 0, f"restore (2026) failed: {out}"

        restored_2026_root = restore_2026_dir / MAIN_FOLDER_UUID
        assert restored_2026_root.is_dir()
        restored_2026 = _collect_restored_tree(restored_2026_root)

        expected_shared = b"SHARED-BLOB-BETWEEN-KEPT-AND-PURGED-0123456789" * 64
        expected_band0 = b"BAND0-CHUNK0-" * 256 + b"BAND0-CHUNK1-" * 256 + b"BAND0-CHUNK2-" * 256
        expected_jpg = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 32 + b"\xff\xd9"

        expected_2026 = {
            "Users/mac/Documents/empty.txt": b"",
            "Users/mac/Documents/shared-reference.bin": expected_shared,
            "Users/mac/Pictures/family.jpg": expected_jpg,
            "Users/mac/Pictures/sparsebundles/Target.sparsebundle/bands/0": expected_band0,
            "Users/mac/Library/Application Support/Firefox/profiles.ini": (
                b"[Profile0]\nName=default\nPath=Profiles/abc\n"
            ),
            "Users/mac/.claude/projects/chat.jsonl": (b'{"year":2026,"msg":"session log"}\n'),
            "Users/mac/src/myrepo/main.py": (
                b'"""My repo main (2026)."""\nprint("hello from 2026")\n'
            ),
            "Users/mac/src/myrepo/README.md": b"# My Repo\n\nKept sibling documentation.\n",
        }
        assert restored_2026 == expected_2026

        # Confirm zero purged directories exist in the 2026 restored tree.
        for forbidden in (
            "Applications/Xcode-15.app",
            "opt/homebrew",
            "Users/mac/src/myrepo/out",
            "Users/mac/src/myrepo/wt-1234",
            "Users/mac/src/myrepo/.venv-local",
            "Users/mac/src/myrepo/node_modules",
            "Users/mac/.cache",
            "Users/mac/Library/Group Containers/HUAQ24HBR6.dev.orbstack",
            "Users/mac/Library/pnpm",
            "Users/mac/Library/Daemon Containers",
        ):
            assert not (restored_2026_root / forbidden).exists()

        # 5. Historical 2022 snapshot oracle test: isolate ONLY the 2022 .backuprecord.
        shutil.copytree(rewritten, rewritten_2022_only)
        records_dir = (
            rewritten_2022_only
            / built.plan_uuid
            / "backupfolders"
            / MAIN_FOLDER_UUID
            / "backuprecords"
        )
        kept_2022_name = f"{SNAPSHOT_2022_TS:010d}.backuprecord"
        removed_count = 0
        for rec in list(records_dir.rglob("*.backuprecord")):
            if rec.name != kept_2022_name:
                rec.unlink()
                removed_count += 1
        assert removed_count == 2

        rc, out = _run_arq_restore(
            ["addtarget", nick_2022, "local", str(rewritten_2022_only)],
            env=env,
            cwd=tmp_path,
        )
        assert rc == 0, f"addtarget (2022) failed: {out}"
        registered.append(nick_2022)

        rc, out = _run_arq_restore(
            ["restore", nick_2022, built.plan_uuid, MAIN_FOLDER_UUID],
            env=env,
            cwd=restore_2022_dir,
            password=password,
        )
        assert rc == 0, f"restore (2022) failed: {out}"

        restored_2022_root = restore_2022_dir / MAIN_FOLDER_UUID
        assert restored_2022_root.is_dir()
        restored_2022 = _collect_restored_tree(restored_2022_root)

        expected_2022 = {
            **expected_2026,
            "Users/mac/Documents/tax-2022.pdf": (
                b"%PDF-1.7\n2022 Tax Return - Important Historical Record\n%%EOF\n"
            ),
            "Users/mac/.claude/projects/chat.jsonl": (b'{"year":2022,"msg":"session log"}\n'),
            "Users/mac/src/myrepo/main.py": (
                b'"""My repo main (2022)."""\nprint("hello from 2022")\n'
            ),
        }
        assert restored_2022 == expected_2022
    finally:
        for nick in registered:
            _run_arq_restore(["deletetarget", nick], env=env, cwd=tmp_path)
