# Read-only Go prototype

`go/` is a standalone dry-run command for **synthetic sets**. It prints only
removal roots to stdout, one JSON object per line, largest first. Diagnostics
go to stderr. It does not create an output backup, manifest or report file.

The reader authenticates the keyset and ARQO envelopes, checks salted blob IDs,
and reads pack ranges and standalone objects (raw, gzip or Arq LZ4). It walks
native records, including incomplete snapshots, in every folder. It validates
v1–4 trees, descends through removed directories without reporting their
children, and verifies retained data, ACL and xattr blobs. The per-folder
subtree cache distinguishes physical location, raw logical path, depth,
ambiguous ancestors and removed vs retained trees. Hits replay removals with
the current snapshot date. NFC and optional case folding affect matches, not
the spelling of reported paths. Go's pinned `x/text` uses Unicode 15 tables;
Python with Unicode 16 or later (17 here) can normalize or case-fold newer
characters differently, changing matches or sibling collision detection.

The Go LZ4 decoder deliberately rejects zero match offsets and enforces the
LZ4 block format's end-of-block rules. The Python binding tested here
(liblz4 1.11.1) accepts some invalid blocks in both cases. For example,
Python returns 32 bytes for `00000020ee6162636465666768696a6b6c6d6e080000`,
but Go rejects it because the last match leaves no final literals.

## Not implemented

This is not a replacement for Python's safety checks or verification. Compare
only with Python `rewrite --dry-run --no-default-protect` using the same rules
and case mode. The prototype omits:

- Protected-path checks and overrides, folder drops, descendant reports,
  rewrite and pack-size simulation, and any apply mode.
- Full plan inventory: rejecting unexpected top-level files and directories,
  decoding `backupplan.json` and `backupfolders.json`, reading `keyset_history`
  or an unused `encryptedkeyset.dat` on plaintext sets, and checking folder
  `storageClass` types. Reserved namespace comparisons use lowercase rather
  than Python's full case folding.
- Scanning all object directories for storage accounting and unsafe entries,
  including unreferenced objects. Go checks files during individual reads,
  not Python's file-version consistency across reads.
- Python's JSON float round-trip check and some explicit `null` rejections:
  `additionalUnpackedBlobDirs`, record `relativePath` and `nodeTreeVersion`,
  root `aclBlobLoc`, `dataBlobLocs`, `xattrsBlobLocs`, `itemSize` and
  `containedFilesCount`, and location `isLargePack`.
- Type and range checks on unused JSON root-node fields: `computerOSType`,
  modification/change/creation times (seconds and nanoseconds), `userName`,
  `groupName`, `deleted`, `mac_st_*`, `winAttrs`, `reparseTag` and
  `reparsePointIsDirectory`. The binary tree decoder still checks the full
  wire layout.
- Validation and filtering of `backupRecordErrors`: `errorCount` agreement,
  entry structure, `pathIsDirectory`, path parsing, lookup, ambiguity and
  consistency of `localPath` and `relativePath`. Go also skips patching and
  revalidating rewritten records.

## Build and test

From the repository root, use Go 1.27 (including `encoding/json/v2`) and uv:

```sh
uv sync
(cd go && go vet ./... && go test -count=1 ./...)
```

`TestDifferentialRemovalRoots` invokes `uv run arq-purge generate-synthetic`
for versions 3 and 4, the only choices exposed by that CLI. For versions 1
and 2, `tests/go_synthetic.py` uses the same Python synthetic writer with a
small dataset compatible with v1's lack of large packs. Each version runs
both encrypted and plaintext. The test compares the complete JSONL byte
streams, including order, escaping, dates and whitespace. Fixtures include
shared subtrees, deleted files, a filename matching a directory-only glob,
multiple folders, and a decomposed name matched by a composed pattern.
The v1/v2 cases explicitly check that the NFC match, second folder and float
snapshot dates (including `1e+16`) appear. `TestDifferentialMalformedLZ4`
requires both decoders to reject the same malformed blocks.

Repeat `--rules-file` and/or `--exclude` as needed. Rules from files precede
inline exclusions. Add `--case-insensitive` for folded comparisons. For
encrypted sets use `--password-env NAME` or pipe one line to `--password-stdin`.
Supply a physical source path without symlinks. The command has no write mode.

## Same-set comparison

Apple M1 Pro, macOS 27.2.1, Homebrew Go 1.27.5, CPython 3.15.2. One encrypted
v4 set with 5,000 snapshots, changing root trees and shared subtrees (24 MiB
on disk). The workload emphasizes snapshot metadata and cache reuse, not
large-file throughput. All three comparisons produced **six byte-identical
JSON lines** per run.

| Command | Wall time (seconds) | Median wall | Median peak RSS |
| --- | --- | ---: | ---: |
| Python dry run | 4.08, 4.13, 4.08 | 4.08 s | 77,627,392 bytes (74.0 MiB) |
| Go dry run | 3.26, 2.95, 2.90 | 2.95 s | 21,970,944 bytes (21.0 MiB) |

These are independent medians of `real` and `maximum resident set size` from
macOS `/usr/bin/time -l`, with warm filesystem caches. Build, generation and
uv startup are excluded. Both commands verify retained payloads. Python also
builds a full plan inventory, scans the object directories, simulates rewriting
and computes storage savings. On this encrypted set that includes compressing
and re-encrypting rewritten trees and records even in dry run. The difference
is not a language-only speedup or a forecast for real backup sets.

Reproduce from the repository root after `uv sync`:

```sh
set -eu
d=$(mktemp -d)
d=$(cd "$d" && pwd -P)
export GO_SYNTH_PASS=synthetic
uv run python tests/go_synthetic.py --output-root "$d/set" --tree-version 4 \
  --snapshots 5000 --password-env GO_SYNTH_PASS
(cd go && go build -o "$d/arq-purge-go" .)
set -- --source-root "$d/set" --plan-uuid 11111111-2222-3333-4444-555555555555 \
  --password-env GO_SYNTH_PASS --exclude 'wt-*/' \
  --exclude '/Users/demo/project/**/Café/' --exclude '**/*.tmp'
for i in 1 2 3; do
  /usr/bin/time -l .venv/bin/arq-purge rewrite --dry-run --no-default-protect \
    --removed-report "$d/python$i.jsonl" "$@" > "$d/py$i.out" 2> "$d/py$i.time"
  /usr/bin/time -l "$d/arq-purge-go" "$@" > "$d/go$i.jsonl" 2> "$d/go$i.time"
  cmp "$d/python$i.jsonl" "$d/go$i.jsonl"
  head -2 "$d/py$i.time" "$d/go$i.time"
done
```
