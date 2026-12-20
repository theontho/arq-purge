#!/usr/bin/env python3
"""Extract per-generation differences from an Arq test set so other backup tools can be
benchmarked on exactly the files Arq stored.

Walks the metadata of every snapshot (oldest first = generation N, no content decrypted)
and keys every file by its blob identifiers. Volatile paths (not identical in all
generations) are decrypted per generation into OUT/genN/<path> with mode and mtime, and
checked against the disk manifest. Sparse files are written with their holes skipped and
must match the manifest. OUT/plan.json holds the volatile paths with their
per-generation sha256 and every path Arq stored in any generation, so patch_tree.py can
move a working tree between generations and drop what Arq skipped (Time Machine
exclusions, AppleDouble files). Password on stdin. Read-only on the backup set.

usage: extract_generations.py ROOT PLAN MANIFEST_DIR OUT_DIR
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

from arq_purge.blobs import ObjectReader
from arq_purge.format import decode_tree
from arq_purge.model import Node, NodeV4Ext
from arq_purge.verify import read_inventory

Listing = dict[str, list[bytes | None]]


def write_sparse(
    stream: BinaryIO, chunks: Iterable[bytes], ext: NodeV4Ext, content: hashlib._Hash, path: str
) -> None:
    """Arq's data blobs hold a sparse file's whole logical content, holes as zeros (seen
    on the home set: a 160 GB VM image in 40 MB blobs). Seek over each hole instead of
    writing it, and fail unless every hole really is zero and the sizes agree."""
    holes = [(hole.first, hole.first + hole.second) for hole in ext.holes]
    previous_end = 0
    for start, end in holes:
        if not previous_end <= start < end <= ext.sparse_logical_size:
            raise SystemExit(f"sparse holes out of order or bounds: {path}")
        previous_end = end
    pos = index = 0
    for chunk in chunks:
        content.update(chunk)
        view = memoryview(chunk)
        offset = 0
        while offset < len(chunk):
            at = pos + offset
            while index < len(holes) and holes[index][1] <= at:
                index += 1
            if index < len(holes) and holes[index][0] <= at:
                take = min(len(chunk) - offset, holes[index][1] - at)
                if chunk.count(0, offset, offset + take) != take:
                    raise SystemExit(f"sparse hole holds data, hole layout misread: {path}")
                stream.seek(take, os.SEEK_CUR)
            else:
                next_hole = holes[index][0] if index < len(holes) else at + len(chunk)
                take = min(len(chunk) - offset, next_hole - at)
                stream.write(view[offset : offset + take])
            offset += take
        pos += len(chunk)
    if pos != ext.sparse_logical_size:
        raise SystemExit(f"sparse file is {pos:,} bytes, not its logical size: {path}")
    stream.truncate(pos)


def main() -> int:
    root, plan, manifest_dir, out_dir = (Path(a) for a in sys.argv[1:5])
    password = sys.stdin.read().strip()
    generations = 0
    while (manifest_dir / f"gen{generations + 1}.json").exists():
        generations += 1
    inventory = read_inventory(root, str(plan), password)
    reader = ObjectReader(root, str(plan), inventory.config, inventory.keyset)
    records = sorted(
        (doc for folder in inventory.folders for doc in folder.records.values()),
        key=lambda doc: doc.creation_date,
    )[:generations]
    def listing(node: Node, rel: str, out: Listing, gen: int, gens: int) -> None:
        # One shared dict of path -> per-generation 12-byte digests keeps memory to a
        # fraction of per-snapshot dicts of blob-id tuples (1.8 M paths x 3 generations).
        assert node.tree_blob_loc is not None
        for name, child in decode_tree(reader.plaintext(node.tree_blob_loc)).children:
            path = f"{rel}/{name}"
            if child.deleted:
                continue
            if child.tree_blob_loc is not None:
                listing(child, path, out, gen, gens)
            else:
                kind = b"l" if stat.S_ISLNK(child.mac_st_mode) else b"f"
                ids = b"\0".join(loc.blob_identifier.encode() for loc in child.data_blob_locs)
                digest = hashlib.blake2b(kind + b"\0" + ids, digest_size=12).digest()
                out.setdefault(path, [None] * gens)[gen] = digest

    def nodes_for(node: Node, rel: str, wanted: set[str], prefixes: set[str],
                  out: dict[str, Node]) -> None:
        assert node.tree_blob_loc is not None
        for name, child in decode_tree(reader.plaintext(node.tree_blob_loc)).children:
            path = f"{rel}/{name}"
            if child.deleted:
                continue
            if child.tree_blob_loc is not None:
                if path in prefixes:
                    nodes_for(child, path, wanted, prefixes, out)
            elif path in wanted:
                out[path] = child

    try:
        table: Listing = {}
        for gen, doc in enumerate(records):
            listing(doc.node, "", table, gen, len(records))
        union = table.keys()
        volatile = sorted(p for p, digests in table.items() if len(set(digests)) > 1)
        print(f"{len(records)} snapshots, {len(union):,} stored paths, {len(volatile):,} volatile")
        values: dict[str, list[str | None]] = {p: [] for p in volatile}
        problems: list[str] = []
        for generation in range(1, len(records) + 1):
            target = out_dir / f"gen{generation}"
            wanted = {p for p in volatile if table[p][generation - 1] is not None}
            prefixes = {
                "/".join(parts[:i]) for p in wanted for parts in [p.split("/")]
                for i in range(2, len(parts))
            }
            nodes: dict[str, Node] = {}
            nodes_for(records[generation - 1].node, "", wanted, prefixes, nodes)
            # A home manifest parses to ~0.7 GiB; load one at a time and keep only the
            # volatile entries it is checked against.
            manifest = json.loads((manifest_dir / f"gen{generation}.json").read_text())
            disk_values = {p: manifest[p] for p in wanted if p in manifest}
            del manifest
            for path in volatile:
                if path not in wanted:
                    values[path].append(None)
                    continue
                child = nodes[path]
                dest = target / path.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                if stat.S_ISLNK(child.mac_st_mode):
                    data = b"".join(reader.plaintext(loc) for loc in child.data_blob_locs)
                    os.symlink(data.decode(), dest)
                    value = "symlink:" + data.decode()
                else:
                    sparse = child.v4_ext if child.v4_ext and child.v4_ext.is_sparse else None
                    # Stream blob by blob: a volatile file can be several GiB.
                    content = hashlib.sha256()
                    chunks = (reader.plaintext(loc) for loc in child.data_blob_locs)
                    with dest.open("wb") as stream:
                        if sparse is not None:
                            write_sparse(stream, chunks, sparse, content, path)
                        else:
                            for chunk in chunks:
                                content.update(chunk)
                                stream.write(chunk)
                    os.chmod(dest, child.mac_st_mode & 0o7777 | 0o600)
                    mtime = child.modification_time_sec + child.modification_time_nsec / 1e9
                    os.utime(dest, (mtime, mtime))
                    value = content.hexdigest()
                    if sparse is not None:
                        # The disk manifest is the only check of the hole reading above.
                        if disk_values.get(path) != value:
                            raise SystemExit(
                                f"gen{generation} sparse {path}: sha256 does not match the disk "
                                "manifest; the sparse hole interpretation is wrong"
                            )
                        print(
                            f"gen{generation} sparse {path}: {sparse.sparse_logical_size:,} bytes, "
                            f"{len(sparse.holes):,} holes, sha256 matches the disk manifest"
                        )
                values[path].append(value)
                disk = disk_values.get(path)
                if disk is not None and disk != value:
                    problems.append(f"gen{generation} {path}: backup differs from disk manifest")
            print(f"gen{generation}: extracted {sum(v[-1] is not None for v in values.values()):,}")
        (out_dir / "plan.json").write_text(
            json.dumps({"volatile": values, "stored": sorted(union)}, sort_keys=True)
        )
        for problem in problems[:20]:
            print("   ", problem)
        return 1 if problems else 0
    finally:
        reader.close()


if __name__ == "__main__":
    raise SystemExit(main())
