#!/usr/bin/env python3
"""Check every snapshot of a (purged) test backup set against per-generation ground truth.

For each snapshot (oldest first = generation 1, 2, ...):
  * every file the rules keep must be present, with identical content (sha256 of the
    concatenated decrypted chunks) or identical symlink target;
  * nothing the rules remove may be present;
  * nothing may exist that was not on disk at that generation.
Subtrees and file contents are memoised by identity, so unchanged data shared between
snapshots (or duplicated files) is decrypted once. Read-only.

usage: check_generations.py ROOT PLAN MANIFEST_DIR RULES MODE [ORIGINAL_ROOT]  (password on stdin)
  MODE: original | purged | purged:N (rules apply to snapshots 1..N only)
  ORIGINAL_ROOT: when given, the expected listing is what Arq actually backed up in the
  original set (cross-checked against the disk hashes) minus rule matches, instead of the
  raw disk manifest (Arq legitimately skips Time-Machine-excluded items and ._ files).
"""

from __future__ import annotations

import hashlib
import os
import json
import stat
import sys
from pathlib import Path

from arq_purge.blobs import ObjectReader
from arq_purge.format import decode_tree
from arq_purge.model import Node
from arq_purge.rules import RuleSet, parse_posix_parts
from arq_purge.verify import read_inventory

Listing = dict[str, str]


class Walker:
    def __init__(self, reader: ObjectReader) -> None:
        self.reader = reader
        self.trees: dict[str, Listing] = {}
        self.contents: dict[tuple[str, ...], str] = {}
        self.xattrs: dict[str, bool] = {}

    def content(self, node: Node) -> str:
        key = tuple(loc.blob_identifier for loc in node.data_blob_locs)
        digest = self.contents.get(key)
        if digest is None:
            h = hashlib.sha256()
            for loc in node.data_blob_locs:
                h.update(self.reader.plaintext(loc))
            digest = h.hexdigest()
            self.contents[key] = digest
        return digest

    def tree(self, node: Node) -> Listing:
        assert node.tree_blob_loc is not None
        key = node.tree_blob_loc.blob_identifier
        cached = self.trees.get(key)
        if cached is not None:
            return cached
        result: Listing = {}
        for name, child in decode_tree(self.reader.plaintext(node.tree_blob_loc)).children:
            if child.deleted:
                continue
            if child.tree_blob_loc is not None:
                for rel, value in self.tree(child).items():
                    result[f"/{name}{rel}"] = value
            elif stat.S_ISLNK(child.mac_st_mode):
                data = b"".join(self.reader.plaintext(loc) for loc in child.data_blob_locs)
                result[f"/{name}"] = "symlink:" + data.decode()
            else:
                result[f"/{name}"] = self.content(child)
                if child.xattrs_blob_locs:
                    self.xattrs[name] = True
        self.trees[key] = result
        return result


def main() -> int:
    root, plan, manifests, rules_file, mode = sys.argv[1:6]
    password = sys.stdin.read().strip()
    purged_rules = RuleSet.from_file(Path(rules_file))
    upto = 0 if mode == "original" else int(mode.split(":")[1]) if ":" in mode else 10**9
    inventory = read_inventory(Path(root), plan, password)
    reader = ObjectReader(Path(root), plan, inventory.config, inventory.keyset)
    walker = Walker(reader)
    original: list[Node] = []
    original_reader = None
    if len(sys.argv) > 6:
        original_inventory = read_inventory(Path(sys.argv[6]), plan, password)
        original_reader = ObjectReader(
            Path(sys.argv[6]), plan, original_inventory.config, original_inventory.keyset
        )
        original = [
            doc.node
            for doc in sorted(
                (d for f in original_inventory.folders for d in f.records.values()),
                key=lambda d: d.creation_date,
            )
        ]
    original_walker = Walker(original_reader) if original_reader else None
    records = sorted(
        (doc for folder in inventory.folders for doc in folder.records.values()),
        key=lambda doc: doc.creation_date,
    )
    failures = 0
    try:
        for generation, doc in enumerate(records, start=1):
            truth_path = Path(manifests) / f"gen{generation}.json"
            if not truth_path.exists():
                print(f"snapshot {generation}: no ground truth (written after the test generations)")
                continue
            rules = purged_rules if generation <= upto else RuleSet(())
            base = parse_posix_parts(doc.local_path, require_absolute=True)
            truth: Listing = json.loads(truth_path.read_text())
            if original_walker is not None:
                source = original_walker.tree(original[generation - 1])
                disagree = [r for r, d in source.items() if r in truth and truth[r] != d]
                unknown = [r for r in source if r not in truth]
                if disagree or unknown:
                    print(f"    original backup disagrees with disk truth: {len(disagree)} differ, {len(unknown)} unknown")
                    failures += 1
                truth = source
            expected = {}
            for rel, digest in truth.items():
                rel_parts = tuple(rel.strip("/").split("/"))
                if rules.match_or_ancestor((*base, *rel_parts), rel_parts, is_dir=False) is None:
                    expected[rel] = digest
            actual = walker.tree(doc.node)
            missing = sorted(set(expected) - set(actual))
            dump = os.environ.get("CHECK_DUMP_MISSING")
            if dump:
                Path(f"{dump}.gen{generation}").write_text("\n".join(missing))
            if os.environ.get("CHECK_MAX_SNAPSHOT") == str(generation - 1):
                break
            extra = sorted(set(actual) - set(expected))
            changed = sorted(r for r in set(expected) & set(actual) if expected[r] != actual[r])
            ok = not (missing or extra or changed)
            failures += not ok
            print(
                f"snapshot {generation}: {'OK' if ok else 'FAIL'}  kept {len(actual):,}/{len(truth):,} "
                f"files (rules removed {len(truth) - len(expected):,}), content-identical "
                f"{len(expected) - len(changed) - len(missing):,}, "
                f"tax-2022.pdf {'present' if '/Documents/tax-2022.pdf' in actual else 'absent'}, "
                f"decoy {'present' if '/Documents/wt-2023-taxes.pdf' in actual else 'ABSENT'}"
            )
            for label, items in (("missing", missing), ("unexpected", extra), ("changed", changed)):
                for rel in items[:8]:
                    print(f"    {label}: {rel}")
                if len(items) > 8:
                    print(f"    ... {len(items) - 8} more {label}")
    finally:
        reader.close()
        if original_reader is not None:
            original_reader.close()
    print(f"(decrypted {len(walker.contents):,} unique file contents, {len(walker.trees):,} unique trees)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
