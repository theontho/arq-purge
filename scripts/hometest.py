#!/usr/bin/env python3
"""Home-scale real-data test source: an APFS clone of ~ (minus secrets and the Photos
library), mutated per generation, with ground-truth manifests.

Only the clone under ROOT/mac is ever modified. The test set is encrypted with the
test password, which sits in plaintext files, so credential stores are left out of
the clone and scrubbed from it; synthetic browser profiles stand in for real ones.

    scripts/hometest.py --root ~/arq-purge-hometest --gen 1 --manifests .hometest-manifests
    scripts/hometest.py --root ... --gen 2|3 --manifests .hometest-manifests
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from bigtest import CACHE_NAME, manifest, rng_bytes  # noqa: E402

HOME = Path.home()

# Top-level entries (relative to ~) that are never cloned.
SKIP = {
    ".Trash", ".ssh", ".gnupg", ".azure", ".kube", ".gsutil", ".docker", ".aws", ".netrc",
    ".npmrc", ".claude.json", ".claude.json.backup", "arq-purge-bigtest", "arq-purge-gd",
    "arq-purge-gdtest", "arq-purge-testdata", "arq-purge-hometest",
}
SKIP_GLOBS = (".claude.json.tmp.*",)
# Directories whose children are cloned one by one, minus the listed children.
SPLIT = {
    "Library": {"CloudStorage", "Mobile Documents", "Keychains", "Mail", "Messages", "Safari",
                "Cookies", "Photos", "Accounts", "IdentityServices", "Caches"},
    "Library/Caches": {"mbx"},
    "Library/Application Support": {"Firefox", "BraveSoftware", "Google", "TorBrowser-Data",
                                    "com.apple.TCC", "1Password"},
    "Pictures": {"Photos Library.photoslibrary"},
    ".config": {"op", "gh", "arq-purge-test", "arq-purge-real", "op-session"},
    ".codex": {"auth.json"},
}
# Files scrubbed anywhere in the clone after copying.
SCRUB = ("auth.json", "credentials", "credentials.json", "*.pem", "id_rsa*", "id_ed25519*",
         "id_ecdsa*", "hosts.yml", "*.token", ".netrc", ".npmrc", ".pypirc", "*.keychain-db")


def clone(rel: str, home: Path) -> None:
    source, target = HOME / rel, home / rel
    if rel in SPLIT:
        target.mkdir(parents=True, exist_ok=True)
        for child in sorted(os.listdir(source)):
            if child not in SPLIT[rel]:
                clone(f"{rel}/{child}", home)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    # cp -c uses clonefile (no data copied); -R keeps symlinks; TCC-protected entries fail.
    subprocess.run(["cp", "-cpR", str(source), str(target)], check=False,
                   stderr=subprocess.DEVNULL)


def scrub(home: Path) -> int:
    removed = 0
    for dirpath, _dirnames, filenames in os.walk(home):
        for name in filenames:
            if any(fnmatch.fnmatch(name, pattern) for pattern in SCRUB):
                os.unlink(os.path.join(dirpath, name))
                removed += 1
    return removed


def decoys(home: Path) -> None:
    support = home / "Library/Application Support"
    firefox = support / "Firefox/Profiles/test.default-release"
    (firefox / "cache2/entries").mkdir(parents=True, exist_ok=True)
    (firefox / "places.sqlite").write_bytes(rng_bytes("places", 2_000_000))
    (firefox / "cache2/entries/ABCDEF").write_bytes(rng_bytes("ffcache", 100_000))
    brave = support / "BraveSoftware/Brave-Browser/Default"
    (brave / "Cache/Cache_Data").mkdir(parents=True, exist_ok=True)
    (brave / "History").write_bytes(rng_bytes("history", 1_000_000))
    (brave / "Cache/Cache_Data/data_0").write_bytes(rng_bytes("bcache", 100_000))
    tor = support / "TorBrowser-Data/Browser/profile.default"
    tor.mkdir(parents=True, exist_ok=True)
    (tor / "prefs.js").write_text("// synthetic test profile\n")
    documents = home / "Documents"
    documents.mkdir(exist_ok=True)
    (documents / "tax-2022.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("tax", 300_000))
    (documents / "wt-2023-taxes.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("decoy", 50_000))
    history = home / ".cache/old-history-decoy"
    history.mkdir(parents=True, exist_ok=True)
    (history / "decoy-branches.bundle").write_bytes(rng_bytes("bundle", 500_000))


def gen1(root: Path) -> None:
    home = root / "mac"
    if home.exists():
        raise SystemExit(f"{home} exists")
    home.mkdir(parents=True)
    for name in sorted(os.listdir(HOME)):
        if name in SKIP or any(fnmatch.fnmatch(name, g) for g in SKIP_GLOBS):
            continue
        clone(name, home)
    # We own every cloned file; make all readable so manifests match what Arq (root) stores.
    subprocess.run(["chmod", "-R", "u+rwX", str(home)], check=False, stderr=subprocess.DEVNULL)
    print(f"scrubbed {scrub(home)} credential-like files")
    decoys(home)


def gen2(root: Path) -> None:
    home = root / "mac"
    (home / "Documents/tax-2022.pdf").unlink(missing_ok=True)  # only in generation 1
    for path in sorted((home / "src").glob("*/README.md"))[:60]:
        path.write_text(path.read_text(errors="replace") + "\nedited in generation 2\n")
    new_out = home / "src/out-gen2"
    new_out.mkdir(parents=True, exist_ok=True)
    (new_out / "bundle.bin").write_bytes(rng_bytes("out2", 30_000_000))
    cache = home / "Library/Caches/arq-purge-gen2"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "blob.bin").write_bytes(rng_bytes("cache2", 50_000_000))
    worktrees = sorted((home / "src").glob("*/.claude/worktrees/*"))
    for path in worktrees[: len(worktrees) // 2]:
        shutil.rmtree(path, ignore_errors=True)
    (home / "Library/Application Support/Firefox/Profiles/test.default-release/places.sqlite"
     ).write_bytes(rng_bytes("places2", 2_000_000))


def gen3(root: Path) -> None:
    home = root / "mac"
    (home / "Documents/report-2026.pdf").write_bytes(b"%PDF-1.7\n" + rng_bytes("report", 200_000))
    for path in sorted((home / "src").glob("*/pyproject.toml"))[:40]:
        path.write_text(path.read_text(errors="replace") + "\n# generation 3\n")
    shutil.rmtree(home / "Library/Caches/arq-purge-gen2", ignore_errors=True)
    downloads = sorted(p for p in (home / "Downloads").iterdir() if p.is_file()) if (
        home / "Downloads").is_dir() else []
    for path in downloads[:20]:
        path.unlink()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--gen", type=int, required=True, choices=(1, 2, 3))
    parser.add_argument("--manifests", type=Path, required=True)
    args = parser.parse_args()
    {1: gen1, 2: gen2, 3: gen3}[args.gen](args.root)
    args.manifests.mkdir(parents=True, exist_ok=True)
    result = manifest(args.root / "mac", args.manifests / CACHE_NAME)
    (args.manifests / f"gen{args.gen}.json").write_text(json.dumps(result, sort_keys=True))
    print(f"generation {args.gen}: {len(result)} files")


if __name__ == "__main__":
    main()
