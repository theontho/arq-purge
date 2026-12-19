#!/usr/bin/env python3
"""Large real-data test source: APFS clones of ~/src and ~/work, mutated per generation.

Only the clone under ROOT/mac is ever modified. Ground-truth manifests
(sha256 per file, symlink targets) are cached by (inode, size, mtime) so later
generations only rehash what changed.

    scripts/bigtest.py --root ~/arq-purge-bigtest --gen 1   # clone + manifest
    scripts/bigtest.py --root ... --gen 2|3                          # mutate + manifest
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

CACHE_NAME = ".hash-cache.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest(root: Path, cache_file: Path) -> dict[str, str]:
    cache: dict[str, list[object]] = json.loads(cache_file.read_text()) if cache_file.exists() else {}
    result: dict[str, str] = {}
    new_cache: dict[str, list[object]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            path = Path(dirpath, name)
            rel = "/" + str(path.relative_to(root))
            info = path.lstat()
            if path.is_symlink():
                result[rel] = "symlink:" + os.readlink(path)
                continue
            if not path.is_file():
                continue
            key = [info.st_ino, info.st_size, info.st_mtime_ns]
            hit = cache.get(rel)
            digest = str(hit[3]) if hit and hit[:3] == key else sha256(path)
            new_cache[rel] = [*key, digest]
            result[rel] = digest
    cache_file.write_text(json.dumps(new_cache))
    return result


def rng_bytes(seed: str, size: int) -> bytes:
    return random.Random(seed).randbytes(size)


SOURCES = ["src", "work"]


def gen1(root: Path) -> None:
    home = root / "mac"
    if home.exists():
        raise SystemExit(f"{home} exists")
    home.mkdir(parents=True)
    for name in SOURCES:
        # cp -c uses clonefile: no data is copied; -R keeps symlinks as symlinks.
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "-cpR", str(Path.home() / name), str(home / name)], check=False)
    # Make sure a known personal file and a decoy exist at known places.
    (home / "Documents").mkdir()
    (home / "Documents/tax-2022.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("tax", 300_000))
    (home / "Documents/wt-2023-taxes.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("decoy", 50_000))


def biggest_dirs(base: Path, name: str, limit: int) -> list[Path]:
    found = [Path(p) for p, d, _ in os.walk(base) if os.path.basename(p) == name]
    return sorted(found, key=lambda p: str(p))[:limit]


def gen2(root: Path) -> None:
    home = root / "mac"
    (home / "Documents/tax-2022.pdf").unlink(missing_ok=True)  # only in generation 1
    worktrees = sorted((home / "src").glob("*/.claude/worktrees/*"))
    for path in worktrees[: len(worktrees) // 2]:
        shutil.rmtree(path)
    repos = sorted(p for p in (home / "src").iterdir() if p.is_dir())
    new_out = repos[0] / "out"
    new_out.mkdir(exist_ok=True)
    (new_out / "bundle.bin").write_bytes(rng_bytes("out2", 30_000_000))
    for path in sorted((home / "src").glob("*/README.md"))[:40]:
        path.write_text(path.read_text(errors="replace") + "\nedited in generation 2\n")
    modules = biggest_dirs(home / "src", "node_modules", 1)
    if modules:
        target = home / "src/node_modules-copy-gen2"
        if not target.exists():
            subprocess.run(["cp", "-cpR", str(modules[0]), str(target)], check=False)


def gen3(root: Path) -> None:
    home = root / "mac"
    for path in sorted((home / "src").glob("*/wt-*"))[:3]:
        shutil.rmtree(path, ignore_errors=True)
    (home / "Documents/report-2026.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("report", 200_000))
    for path in sorted((home / "src").glob("*/pyproject.toml"))[:30]:
        path.write_text(path.read_text(errors="replace") + "\n# generation 3\n")
    for venv in sorted((home / "src").glob("*/.venv-*"))[:1]:
        shutil.rmtree(venv)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--gen", type=int, required=True, choices=(1, 2, 3))
    parser.add_argument("--manifests", type=Path, required=True)
    parser.add_argument("--sources", default="src,work", help="comma list relative to ~")
    args = parser.parse_args()
    SOURCES[:] = args.sources.split(",")
    {1: gen1, 2: gen2, 3: gen3}[args.gen](args.root)
    args.manifests.mkdir(parents=True, exist_ok=True)
    result = manifest(args.root / "mac", args.manifests / CACHE_NAME)
    (args.manifests / f"gen{args.gen}.json").write_text(json.dumps(result, sort_keys=True))
    print(f"generation {args.gen}: {len(result)} files")


if __name__ == "__main__":
    main()
