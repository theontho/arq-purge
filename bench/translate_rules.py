#!/usr/bin/env python3
"""Translate arq-purge rules into other backup tools' exclude syntaxes, for benchmarks.

arq-purge rules are directory-only (trailing /). Anchored rules start with /Users/*/ and
are re-anchored at ROOT; unanchored ones match at any depth. Directory-only semantics
cannot be expressed in restic, rustic, borg or kopia exclude patterns, so their patterns
also match files of the same name; kopia removes by file name only, so anchored rules
and rules with path components cannot be expressed there at all (listed in
kopia-skipped.txt).

usage: translate_rules.py RULES_FILE ROOT OUT_DIR
"""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    rules_file, root, out = Path(sys.argv[1]), sys.argv[2].rstrip("/"), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    restic: list[str] = []
    rustic: list[str] = []
    borg: list[str] = []
    kopia: list[str] = []
    skipped: list[str] = []
    for raw in rules_file.read_text().splitlines():
        rule = raw.strip()
        if not rule or rule.startswith("#"):
            continue
        body = rule.rstrip("/")
        if body.startswith("/Users/*/"):
            path = f"{root}/{body.removeprefix('/Users/*/')}"
            restic.append(path)
            rustic.append(f"!{path}")
            borg.append(f"- sh:{path.lstrip('/')}")
            skipped.append(rule)
        elif body.startswith("/"):
            skipped.append(rule)  # absolute system path outside any test root
        else:
            restic.append(body)
            rustic.append(f"!**/{body}")
            borg.append(f"- sh:**/{body}")
            if "/" in body or "**" in body:
                skipped.append(rule)
            else:
                kopia.append(body)
    for name, lines in (("restic-excludes.txt", restic), ("rustic-globs.txt", rustic),
                        ("borg-patterns.txt", borg), ("kopia-filenames.txt", kopia),
                        ("kopia-skipped.txt", skipped)):
        (out / name).write_text("\n".join(lines) + "\n")
    print(f"restic {len(restic)}, rustic {len(rustic)}, borg {len(borg)}, "
          f"kopia {len(kopia)} (cannot express {len(skipped)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
