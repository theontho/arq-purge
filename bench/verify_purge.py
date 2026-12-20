#!/usr/bin/env python3
"""Measure how faithfully each tool's retroactive purge applied the arq-purge rules.

The expected file set of generation N is every path Arq stored in that generation
(extract/plan.json: `stored`, minus `volatile` paths absent in N) minus the paths that
rules/purge-rules.txt removes, matched with arq_purge.rules.RuleSet after re-anchoring
/Users/*/ at the dataset tree, as translate_rules.py does. Each tool's purged snapshots
are listed on the storage host with the tool's own `ls`, inside one agent-coord lease,
read-only (no locks, no repository cache), and matched to generations by time order.

Files and symlinks are compared; directories only matter when a file is expected in their
place. Every mismatch is one of:
  removed but expected kept   an expected file is missing;
  kept but expected removed   a file the rules remove is still listed;
  other                       a listed file Arq did not store in that generation, or a
                              directory listed where a file is expected.

Writes counts and rule names to bench/fidelity-DATASET.md and prints example paths.
Set BENCH_HOST and BENCH_REMOTE_BASE as for bench.py.

usage: verify_purge.py DATASET [--skip-list] [--output FILE]
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal, TypeAlias

from arq_purge.rules import RuleSet, parse_posix_parts

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = Path(os.environ.get("BENCH_BASE", str(Path.home() / "arq-purge-bench")))
REMOTE_HOME = Path("/home/mac")
REMOTE_BIN = REMOTE_HOME / ".local/bin"
REMOTE_PASSWORD = REMOTE_HOME / ".config/arq-purge-test/password"
REMOTE_OUT = "/tmp/fidelity"
ANCHOR = "/Users/*/"
EXAMPLES = 5

Tool: TypeAlias = Literal["restic", "rustic", "borg", "kopia"]
TOOLS: tuple[Tool, ...] = ("restic", "rustic", "borg", "kopia")
Category: TypeAlias = Literal["removed but expected kept", "kept but expected removed", "other"]
CATEGORIES: tuple[Category, ...] = (
    "removed but expected kept", "kept but expected removed", "other",
)
# Snapshot listing relative to the dataset tree: "/a/b" -> is a directory.
Listing: TypeAlias = dict[str, bool]


class PurgeRules:
    """Purge rules re-anchored at a tree, reporting matches by their original text."""

    def __init__(self, patterns: Iterable[str], root: str) -> None:
        original: dict[str, str] = {}
        for pattern in patterns:
            anchored = pattern
            if pattern.startswith(ANCHOR):
                anchored = root.rstrip("/") + "/" + pattern.removeprefix(ANCHOR)
            original.setdefault(anchored, pattern)
        self.ruleset = RuleSet.from_patterns(list(original))
        self.root = parse_posix_parts(root, require_absolute=True)
        self._original = original
        # Directory (relative parts) -> rule removing it or an ancestor, "" for none.
        self._dirs: dict[tuple[str, ...], str] = {}

    @classmethod
    def from_file(cls, path: Path, root: str) -> PurgeRules:
        lines = (line.strip() for line in path.read_text().splitlines())
        return cls((x for x in lines if x and not x.startswith("#")), root)

    def _match(self, rel: tuple[str, ...], *, is_dir: bool | None) -> str:
        rule = self.ruleset.match(self.root + rel, rel, is_dir=is_dir)
        return "" if rule is None else self._original[rule.raw_pattern]

    def _dir_rule(self, rel: tuple[str, ...]) -> str:
        cached = self._dirs.get(rel)
        if cached is None:
            if rel:
                cached = self._dir_rule(rel[:-1]) or self._match(rel, is_dir=True)
            else:
                rule = self.ruleset.match_or_ancestor(self.root, (), is_dir=True)
                cached = "" if rule is None else self._original[rule.raw_pattern]
            self._dirs[rel] = cached
        return cached

    def removing_rule(self, path: str, *, is_dir: bool | None) -> str | None:
        """Rule that removes PATH (relative to root) or one of its ancestors.

        Same result as RuleSet.match_or_ancestor, with ancestor directories cached.
        """
        rel = parse_posix_parts(path)
        return self._dir_rule(rel[:-1]) or self._match(rel, is_dir=is_dir) or None


@dataclass(frozen=True, slots=True)
class ExpectedSet:
    stored: frozenset[str]  # files and symlinks Arq stored in the generation
    kept: frozenset[str]
    removed: Mapping[str, str]  # path -> rule that removes it


def generation_paths(
    stored: Iterable[str], volatile: Mapping[str, Sequence[str | None]], generation: int
) -> frozenset[str]:
    """Paths Arq stored in GENERATION (1-based), from plan.json."""
    return frozenset(
        p for p in stored if p not in volatile or volatile[p][generation - 1] is not None
    )


def expected_set(
    stored: Iterable[str], volatile: Mapping[str, Sequence[str | None]], generation: int,
    rules: PurgeRules,
) -> ExpectedSet:
    paths = generation_paths(stored, volatile, generation)
    removed: dict[str, str] = {}
    for path in paths:
        rule = rules.removing_rule(path, is_dir=False)
        if rule is not None:
            removed[path] = rule
    return ExpectedSet(paths, paths - removed.keys(), removed)


@dataclass(slots=True)
class Mismatches:
    counts: Counter[Category] = field(default_factory=Counter)
    # (category, rule or reason) -> count, and up to EXAMPLES paths
    reasons: Counter[tuple[Category, str]] = field(default_factory=Counter)
    examples: dict[tuple[Category, str], list[str]] = field(default_factory=dict)

    def add(self, category: Category, reason: str, path: str) -> None:
        self.counts[category] += 1
        self.reasons[category, reason] += 1
        sample = self.examples.setdefault((category, reason), [])
        if len(sample) < EXAMPLES:
            sample.append(path)


NO_RULE = "(no rule)"
NO_RULE_CACHEDIR = "(no rule; inside a CACHEDIR.TAG directory)"


def compare(expected: ExpectedSet, listing: Listing, rules: PurgeRules) -> Mismatches:
    result = Mismatches()
    cache_dirs = {p.removesuffix("/CACHEDIR.TAG") for p in expected.stored
                  if p.endswith("/CACHEDIR.TAG")}
    for path in sorted(expected.kept):
        is_dir = listing.get(path)
        if is_dir is None:
            # Name the rule that would remove it if rules matched files too.
            rule = rules.removing_rule(path, is_dir=None)
            if rule is None:
                parts = path.split("/")
                in_cache_dir = any("/".join(parts[:i]) in cache_dirs for i in range(2, len(parts)))
                rule = NO_RULE_CACHEDIR if in_cache_dir else NO_RULE
            result.add("removed but expected kept", rule, path)
        elif is_dir:
            result.add("other", "directory where a file is expected", path)
    for path, rule in sorted(expected.removed.items()):
        is_dir = listing.get(path)
        if is_dir is False:
            result.add("kept but expected removed", rule, path)
        elif is_dir:
            result.add("other", "directory where a file is expected", path)
    for path, is_dir in sorted(listing.items()):
        if not is_dir and path not in expected.stored:
            result.add("other", "file Arq did not store in this generation", path)
    return result


# --- listing on the storage host --------------------------------------------------------

def remote_script(remote_dataset: str, out: str = REMOTE_OUT, tool_bin: Path = REMOTE_BIN,
                  password: Path = REMOTE_PASSWORD) -> str:
    """One bash script that lists every snapshot of every tool into OUT."""
    q = shlex.quote
    d, out, b, pw = q(remote_dataset), q(out), q(str(tool_bin)), q(str(password))
    return f"""set -uo pipefail
umask 077
rm -rf {out}; mkdir -p {out}; cd {out}
D={d}
fail() {{ echo "$1" >> {out}/failed; echo "FAILED: $1" >&2; }}
(
  export RESTIC_PASSWORD_FILE={pw} RESTIC_REPOSITORY="$D/restic"
  {b}/restic --no-lock --no-cache snapshots --json > restic-snapshots.json || fail restic
  for id in $(ls "$D/restic/snapshots"); do
    {b}/restic --no-lock --no-cache ls --json "$id" 2>>restic.err | gzip > "restic-$id.gz" \\
      || fail "restic $id"
  done
)
(
  export RUSTIC_PASSWORD_FILE={pw} RUSTIC_REPOSITORY="$D/rustic"
  {b}/rustic --no-cache --no-progress snapshots --json > rustic-snapshots.json 2>>rustic.err \\
    || fail rustic
  for id in $(ls "$D/rustic/snapshots"); do
    {b}/rustic --no-cache --no-progress ls --json --long --recursive "$id" 2>>rustic.err \\
      | gzip > "rustic-$id.gz" || fail "rustic $id"
  done
)
(
  export BORG_PASSCOMMAND="cat {pw}" BORG_BASE_DIR={out}/borg-base \\
    BORG_RELOCATED_REPO_ACCESS_IS_OK=yes
  {b}/borg list --bypass-lock --json "$D/borg" > borg-snapshots.json || fail borg
  for name in $({b}/borg list --bypass-lock --short "$D/borg"); do
    {b}/borg list --bypass-lock --json-lines "$D/borg::$name" 2>>borg.err | gzip \\
      > "borg-$name.gz" || fail "borg $name"
  done
)
(
  export KOPIA_PASSWORD="$(cat {pw})" KOPIA_CHECK_FOR_UPDATES=false \\
    KOPIA_PERSIST_CREDENTIALS_ON_CONNECT=false KOPIA_CONFIG_PATH={out}/kopia.config \\
    KOPIA_LOG_DIR={out}/kopia-logs KOPIA_CACHE_DIRECTORY={out}/kopia-cache
  {b}/kopia repository connect filesystem --path="$D/kopia" --readonly >/dev/null 2>>kopia.err \\
    || fail kopia
  {b}/kopia snapshot list --all --json > kopia-snapshots.json 2>>kopia.err || fail kopia
  for id in $(python3 -c 'import json,sys; print(*(s["id"] for s in json.load(sys.stdin)))' \\
      < kopia-snapshots.json); do
    {b}/kopia ls -r "$id" 2>>kopia.err | gzip > "kopia-$id.gz" || fail "kopia $id"
  done
  {b}/kopia repository disconnect >/dev/null 2>&1
)
rm -rf {out}/borg-base {out}/kopia.config* {out}/kopia-logs {out}/kopia-cache
ls -la {out}
test ! -e {out}/failed
"""


def list_remote(host: str, remote_dataset: str, local: Path) -> None:
    command = ["bash", "-c", remote_script(remote_dataset)]
    if os.environ.get("BENCH_WIRED_INTERFACE"):
        subprocess.run([sys.executable, str(REPO_ROOT / "bench/run_step.py"), "--remote",
                        "bench fidelity list", *command], check=True)
    else:
        lease = [
            f"{REMOTE_BIN}/agent-coord", "run", "--label", "bench fidelity list", "--cores", "1",
            "--mem", "2G", "--exclusive-lock", "bench", "--expect", "30m", "--", *command,
        ]
        keepalive = ["-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=10"]
        subprocess.run(["ssh", *keepalive, host, shlex.join(lease)], check=True)
    local.mkdir(parents=True, exist_ok=True)
    subprocess.run(["scp", "-q", "-r", f"{host}:{REMOTE_OUT}/.", str(local)], check=True)
    subprocess.run(["ssh", host, f"rm -rf {REMOTE_OUT}"], check=True)


# --- parsing the listings ---------------------------------------------------------------

def parse_time(text: str) -> datetime:
    """ISO time with up to 9 fractional digits and an optional Z."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    return datetime.fromisoformat(text)


def snapshot_order(tool: Tool, listings: Path) -> list[str]:
    """Snapshot ids (archive names for borg), oldest first."""
    data = json.loads((listings / f"{tool}-snapshots.json").read_text())
    if tool == "restic":
        snaps = [(s["time"], s["id"]) for s in data]
    elif tool == "rustic":
        snaps = [(s["time"], s["id"]) for group in data for s in group["snapshots"]]
    elif tool == "borg":
        snaps = [(s["start"], s["name"]) for s in data["archives"]]
    else:
        snaps = [(s["startTime"], s["id"]) for s in data]
    return [ident for _, ident in sorted(snaps, key=lambda s: parse_time(s[0]))]


def _under_root(path: str, root: str) -> str | None:
    path = "/" + path.lstrip("/")
    if path.startswith(root + "/"):
        return path[len(root):]
    return None


def tool_entries(tool: Tool, file: Path, root: str) -> Iterator[tuple[str, bool]]:
    """(path relative to ROOT, is directory) for every entry under ROOT."""
    with gzip.open(file, "rt", encoding="utf-8", errors="surrogateescape") as stream:
        if tool == "kopia":
            for line in stream:
                _, _, rel = line.rstrip("\n").partition("/")
                yield "/" + rel.rstrip("/"), rel.endswith("/")
            return
        if tool == "rustic":
            nodes: Iterable[Mapping[str, str]] = json.load(stream)
        else:
            nodes = (json.loads(line) for line in stream if line.strip())
        for node in nodes:
            if tool == "restic" and node.get("struct_type") != "node":
                continue
            relative = _under_root(node["path"], root)
            if relative is not None:
                yield relative, node["type"] in ("dir", "d")


def read_listing(tool: Tool, file: Path, root: str) -> Listing:
    return dict(tool_entries(tool, file, root))


# --- report -----------------------------------------------------------------------------

def markdown(dataset: str, results: Mapping[tuple[Tool, int], Mismatches],
             expected: Sequence[ExpectedSet]) -> str:
    gens = range(1, len(expected) + 1)
    lines = [
        f"# Purge fidelity: `{dataset}`",
        "",
        "Generated by `bench/verify_purge.py`. Each tool's purged snapshots were compared",
        "with the expected file set: the files and symlinks Arq stored in that generation",
        "(`extract/plan.json`) minus what `rules/purge-rules.txt` removes, matched with",
        "`arq_purge.rules.RuleSet` with `/Users/*/` re-anchored at the dataset tree.",
        "Directories are compared only where a file is expected.",
        "",
        "Expected files per generation:",
        "",
        "| Gen | Stored by Arq | Expected kept | Expected removed |",
        "|---|---:|---:|---:|",
    ]
    lines += [f"| {g} | {len(e.stored):,} | {len(e.kept):,} | {len(e.removed):,} |"
              for g, e in zip(gens, expected, strict=True)]
    lines += ["", "Mismatches:", "",
              "| Tool | Gen | Removed but expected kept | Kept but expected removed | Other |",
              "|---|---|---:|---:|---:|"]
    for (tool, gen), mm in results.items():
        cells = " | ".join(f"{mm.counts[c]:,}" for c in CATEGORIES)
        lines.append(f"| {tool} | {gen} | {cells} |")
    lines += ["", "By rule or reason (rules as written in `rules/purge-rules.txt`; for",
              "\"removed but expected kept\", the rule that matches the file's name or an",
              "ancestor when directory-only rules are applied to files too;",
              f"`{NO_RULE_CACHEDIR}` marks files no rule matches inside a directory holding",
              "a CACHEDIR.TAG that Arq stored, which a tool that skips cache directories at",
              "backup time never had):", "",
              "| Tool | Category | Rule or reason | "
              + " | ".join(f"Gen {g}" for g in gens) + " |",
              "|---|---|---|" + "---:|" * len(gens)]
    for tool in TOOLS:
        keys = sorted({k for (t, _), mm in results.items() if t == tool for k in mm.reasons},
                      key=lambda k: (CATEGORIES.index(k[0]), k[1]))
        for category, reason in keys:
            counts = [results[tool, g].reasons[category, reason] for g in gens
                      if (tool, g) in results]
            lines.append(f"| {tool} | {category} | `{reason}` | "
                         + " | ".join(f"{c:,}" for c in counts) + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare purged snapshots with the expected set.")
    parser.add_argument("dataset")
    parser.add_argument("--skip-list", action="store_true",
                        help="reuse listings already copied to BENCH_BASE/DATASET/fidelity")
    parser.add_argument("--output", type=Path, help="write the report outside the checkout")
    args = parser.parse_args()
    dataset = args.dataset
    if not dataset or Path(dataset).name != dataset or dataset in (".", ".."):
        parser.error("dataset must be a single directory name")
    root = str(BASE / dataset / "mac")
    listings = BASE / dataset / "fidelity"
    if not args.skip_list:
        host = os.environ.get("BENCH_HOST")
        remote_base = os.environ.get("BENCH_REMOTE_BASE")
        if not host or not remote_base:
            parser.error("BENCH_HOST and BENCH_REMOTE_BASE are required unless --skip-list")
        list_remote(host, str(Path(remote_base) / dataset), listings)

    plan = json.loads((BASE / dataset / "extract/plan.json").read_text())
    stored: list[str] = plan["stored"]
    volatile: dict[str, list[str | None]] = plan["volatile"]
    generations = len(next(iter(volatile.values()), [None, None, None]))
    rules = PurgeRules.from_file(REPO_ROOT / "rules/purge-rules.txt", root)
    expected = [expected_set(stored, volatile, g, rules) for g in range(1, generations + 1)]
    results: dict[tuple[Tool, int], Mismatches] = {}
    for tool in TOOLS:
        order = snapshot_order(tool, listings)
        if len(order) != generations:
            raise SystemExit(f"{tool}: {len(order)} snapshots, expected {generations}")
        for gen, ident in enumerate(order, start=1):
            listing = read_listing(tool, listings / f"{tool}-{ident}.gz", root)
            mm = compare(expected[gen - 1], listing, rules)
            results[tool, gen] = mm
            print(f"{tool} gen{gen} ({ident[:12]}): {len(listing):,} entries; "
                  + ", ".join(f"{c} {mm.counts[c]:,}" for c in CATEGORIES))
            for (category, reason), paths in sorted(mm.examples.items()):
                print(f"    {category} [{reason}] x{mm.reasons[category, reason]:,}: "
                      + "; ".join(paths[:3]))
    out = args.output or REPO_ROOT / f"bench/fidelity-{dataset}.md"
    out.write_text(markdown(dataset, results, expected))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
