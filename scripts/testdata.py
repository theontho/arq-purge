#!/usr/bin/env python3
"""Build successive "generations" of a small home-like tree for a real Arq test plan.

Each generation mutates ~/arq-purge-testdata and records a ground-truth
manifest (sha256 of every regular file, symlink targets) so purged snapshots can later be
checked against what was really on disk at that time.

    scripts/testdata.py --gen 1   # create
    scripts/testdata.py --gen 2   # mutate ... etc.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
from pathlib import Path

ROOT = Path.home() / "arq-purge-testdata"
MANIFESTS = Path(__file__).resolve().parents[1] / ".testdata-manifests"


def blob(seed: str, size: int) -> bytes:
    rng = random.Random(seed)
    return rng.randbytes(size)


def write(rel: str, data: bytes) -> None:
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def text(rel: str, content: str) -> None:
    write(rel, content.encode())


def remove(rel: str) -> None:
    path = ROOT / rel
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def many(prefix: str, count: int, size: int, seed: str) -> None:
    for i in range(count):
        write(f"{prefix}/f{i:04d}.js", blob(f"{seed}-{i}", size))


def gen1() -> None:
    if ROOT.exists():
        raise SystemExit(f"{ROOT} already exists; generation 1 must start fresh")
    # Personal data that must survive in every snapshot that had it.
    write("Documents/tax-2022.pdf", b"%PDF-1.7\n" + blob("tax", 40_000))
    write("Documents/wt-2023-taxes.pdf", b"%PDF-1.7\n" + blob("decoy-wt", 20_000))
    text("Documents/notes.txt", "generation 1 notes\n")
    write("Documents/empty.txt", b"")
    text("Documents/Novel/Cache/chapter1.txt", "A personal folder that happens to be called Cache\n")
    write("Pictures/photo-01.jpg", blob("photo1", 3_000_000))
    write("Pictures/photo-big.jpg", blob("photobig", 12_000_000))
    text("Library/Application Support/App/settings.plist", "<plist>keep me</plist>\n")
    text("src/myrepo/main.py", "print('hello')\n")
    text("src/myrepo/README.md", "# myrepo\n")
    os.symlink("main.py", ROOT / "src/myrepo/link-to-main")
    (ROOT / "src/myrepo/run.sh").write_text("#!/bin/sh\necho run\n")
    (ROOT / "src/myrepo/run.sh").chmod(0o755)
    subprocess.run(
        ["xattr", "-w", "com.example.tag", "keep-this-xattr", str(ROOT / "Documents/notes.txt")],
        check=True,
    )
    # Junk that the purge rules should remove from all history.
    write("Library/Caches/com.app/cache.db", blob("libcache", 2_000_000))
    write("Library/Application Support/App/Cache/blob.bin", blob("appcache", 1_000_000))
    write(".cache/lm/model.bin", blob("model", 8_000_000))
    many("src/myrepo/node_modules/pkg", 300, 900, "nm1")
    many("src/myrepo/.venv/lib", 100, 1_500, "venv1")
    write("src/myrepo/out/build.o", blob("build1", 5_000_000))
    text("src/myrepo/wt-1/main.py", "print('worktree 1')\n")
    many("src/myrepo/wt-1/node_modules/x", 50, 800, "wt1nm")
    sparse = ROOT / "OrbStack/data.img"
    sparse.parent.mkdir(parents=True)
    with sparse.open("wb") as handle:
        handle.truncate(1 << 30)  # 1 GiB logical, sparse
        handle.seek(0)
        handle.write(blob("vm", 4_000_000))


def gen2() -> None:
    remove("Documents/tax-2022.pdf")  # deleted: must survive only in generation 1
    text("Documents/notes.txt", "generation 2 notes\n")
    write("Pictures/photo-02.jpg", blob("photo2", 6_000_000))
    text("src/myrepo/main.py", "print('hello v2')\n")
    text("src/myrepo/wt-2/main.py", "print('worktree 2')\n")
    many("src/myrepo/node_modules/pkg2", 200, 900, "nm2")
    write(".cache/lm/model.bin", blob("model-v2", 8_000_000))
    write("src/myrepo/out/build.o", blob("build2", 5_000_000))


def gen3() -> None:
    remove("src/myrepo/wt-1")
    text("Documents/notes.txt", "generation 3 notes\n")
    write("Documents/report-2026.pdf", b"%PDF-1.7\n" + blob("report", 30_000))
    write("Library/Caches/com.app/cache.db", blob("libcache-v3", 2_000_000))
    many("src/myrepo/.venv/lib2", 80, 1_500, "venv3")


def gen4() -> None:
    """Runs after cutover: Arq must keep working on top of the purged set."""
    text("Documents/notes.txt", "generation 4 notes (after cutover)\n")
    text("Documents/after-cutover.txt", "written after the purged set replaced the original\n")
    write("Pictures/photo-03.jpg", blob("photo3", 2_000_000))


def manifest() -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(ROOT.rglob("*")):
        rel = "/" + str(path.relative_to(ROOT))
        if path.is_symlink():
            result[rel] = "symlink:" + os.readlink(path)
        elif path.is_file():
            result[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gen", type=int, required=True, choices=(1, 2, 3, 4))
    args = parser.parse_args()
    {1: gen1, 2: gen2, 3: gen3, 4: gen4}[args.gen]()
    MANIFESTS.mkdir(exist_ok=True)
    out = MANIFESTS / f"gen{args.gen}.json"
    out.write_text(json.dumps(manifest(), indent=1, sort_keys=True))
    print(f"generation {args.gen}: {len(manifest())} entries -> {out}")


if __name__ == "__main__":
    main()
