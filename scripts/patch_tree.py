#!/usr/bin/env python3
"""Move a working tree between test generations in place (see extract_generations.py).

First removes files and symlinks Arq never stored in any generation (Time Machine
exclusions, AppleDouble files), so every tool backs up the same file set as Arq. Then sets
every volatile path to its value in the target generation. Unchanged files keep their
inode and timestamps, as a real incremental backup source would. Every volatile path is
re-hashed afterwards.

usage: patch_tree.py TREE EXTRACT_DIR TARGET_GEN
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path


def value(path: Path) -> str | None:
    if path.is_symlink():
        return "symlink:" + os.readlink(path)
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_sparse(source: Path, dest: Path) -> None:
    """Copy without writing zero runs, so a sparse VM image (160 GB logical) stays sparse."""
    with source.open("rb") as reader, dest.open("wb") as writer:
        for block in iter(lambda: reader.read(1 << 20), b""):
            if block.count(0) == len(block):
                writer.seek(len(block), os.SEEK_CUR)
            else:
                writer.write(block)
        writer.truncate()
    shutil.copystat(source, dest)


def remove(tree: Path, dest: Path) -> None:
    dest.unlink()
    parent = dest.parent
    while parent != tree and parent.is_dir() and not any(parent.iterdir()):
        parent.rmdir()
        parent = parent.parent


def main() -> int:
    tree, extract_dir = Path(sys.argv[1]), Path(sys.argv[2])
    target_gen = int(sys.argv[3])
    plan = json.loads((extract_dir / "plan.json").read_text())
    stored: set[str] = set(plan["stored"])
    volatile: dict[str, list[str | None]] = plan["volatile"]
    pruned = 0
    for dirpath, dirnames, filenames in os.walk(tree):
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            path = Path(dirpath, name)
            if "/" + str(path.relative_to(tree)) not in stored:
                remove(tree, path)
                pruned += 1
    source = extract_dir / f"gen{target_gen}"
    removed = written = 0
    for rel, values in sorted(volatile.items()):
        dest = tree / rel.lstrip("/")
        want = values[target_gen - 1]
        if want is not None and value(dest) == want:
            continue
        if dest.is_symlink() or dest.is_file():
            remove(tree, dest)
            removed += 1
        if want is None:
            continue
        extracted = source / rel.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        info = extracted.lstat()
        if extracted.is_symlink():
            os.symlink(os.readlink(extracted), dest)
        elif info.st_blocks * 512 < info.st_size:
            copy_sparse(extracted, dest)
        else:
            shutil.copy2(extracted, dest)
        written += 1
    wrong = [r for r, v in volatile.items() if v[target_gen - 1] != value(tree / r.lstrip("/"))]
    (tree.parent / ".bench-generation").write_text(f"{target_gen}\n")
    print(f"gen{target_gen}: pruned {pruned:,} paths Arq never stored; {len(volatile):,} volatile, "
          f"{removed:,} removed, {written:,} written, {len(wrong):,} wrong")
    for rel in wrong[:10]:
        print(f"    wrong: {rel}")
    return 0 if not wrong else 1


if __name__ == "__main__":
    raise SystemExit(main())
