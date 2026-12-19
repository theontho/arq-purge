"""Unit tests for bench/verify_purge.py: expected file set and mismatch classes."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from arq_purge.rules import RuleSet, parse_posix_parts

ROOT = "/Users/mac/bench/dev/mac"
PATTERNS = ["node_modules/", "/Users/*/src/*/out/", "/Users/*/Library/Caches/", "*.log"]
STORED = [
    "/src/p/node_modules/a.js",  # node_modules/
    "/src/node_modules",  # a file: directory-only rules keep it
    "/src/p/out/x.o",  # /Users/*/src/*/out/ re-anchored at ROOT
    "/src/p/q/out/y.o",  # too deep for the anchored rule
    "/Library/Caches/c",  # /Users/*/Library/Caches/
    "/Library/Caches.txt",
    "/a.log",  # *.log matches files too
    "/changed",
    "/gen1-only",
    "/gen3-only/node_modules/z",
    "/tool/CACHEDIR.TAG",
    "/tool/cache.bin",
]
VOLATILE: dict[str, list[str | None]] = {
    "/changed": ["a", "b", "c"],
    "/gen1-only": ["a", None, None],
    "/gen3-only/node_modules/z": [None, None, "c"],
}


def load_verify_purge() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "bench/verify_purge.py"
    spec = importlib.util.spec_from_file_location("verify_purge", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


vp = load_verify_purge()


def test_expected_set_per_generation() -> None:
    rules = vp.PurgeRules(PATTERNS, ROOT)
    gen1 = vp.expected_set(STORED, VOLATILE, 1, rules)
    assert gen1.kept == {
        "/src/node_modules",
        "/src/p/q/out/y.o",
        "/Library/Caches.txt",
        "/changed",
        "/gen1-only",
        "/tool/CACHEDIR.TAG",
        "/tool/cache.bin",
    }
    assert gen1.removed == {
        "/src/p/node_modules/a.js": "node_modules/",
        "/src/p/out/x.o": "/Users/*/src/*/out/",
        "/Library/Caches/c": "/Users/*/Library/Caches/",
        "/a.log": "*.log",
    }
    assert gen1.stored == gen1.kept | gen1.removed.keys()
    gen3 = vp.expected_set(STORED, VOLATILE, 3, rules)
    assert gen3.kept == gen1.kept - {"/gen1-only"}
    assert gen3.removed == {**gen1.removed, "/gen3-only/node_modules/z": "node_modules/"}


def test_removing_rule_matches_ruleset_match_or_ancestor() -> None:
    rules = vp.PurgeRules(PATTERNS, ROOT)
    anchored = RuleSet.from_patterns([p.replace("/Users/*", ROOT) for p in PATTERNS])
    root = parse_posix_parts(ROOT)
    for path in STORED:
        rel = parse_posix_parts(path)
        for is_dir in (False, None):
            rule = anchored.match_or_ancestor(root + rel, rel, is_dir=is_dir)
            want = None if rule is None else rule.raw_pattern.replace(ROOT, "/Users/*")
            assert rules.removing_rule(path, is_dir=is_dir) == want, (path, is_dir)


def test_compare_classifies_mismatches() -> None:
    rules = vp.PurgeRules(PATTERNS, ROOT)
    expected = vp.expected_set(STORED, VOLATILE, 1, rules)
    listing = {
        "/src": True,
        "/src/p": True,
        "/src/p/q/out/y.o": False,
        "/changed": True,  # a directory where a file is expected
        "/gen1-only": False,
        "/a.log": False,  # kept, but *.log removes it
        "/new-file": False,  # Arq never stored it
        "/tool": True,  # cache.bin and the tag are missing
    }
    result = vp.compare(expected, listing, rules)
    assert result.counts == {
        "removed but expected kept": 4,
        "kept but expected removed": 1,
        "other": 2,
    }
    # The file named like a directory-only rule is attributed to that rule.
    assert result.examples["removed but expected kept", "node_modules/"] == ["/src/node_modules"]
    assert result.examples["removed but expected kept", vp.NO_RULE] == ["/Library/Caches.txt"]
    assert result.examples["removed but expected kept", vp.NO_RULE_CACHEDIR] == [
        "/tool/CACHEDIR.TAG",
        "/tool/cache.bin",
    ]
    assert result.examples["kept but expected removed", "*.log"] == ["/a.log"]
    assert result.examples["other", "directory where a file is expected"] == ["/changed"]
    assert result.examples["other", "file Arq did not store in this generation"] == ["/new-file"]
