# Benchmark results

All runs so far are on one setup:
- **Source:** MacBook Pro, M1 Pro, 32 GB RAM, APFS, Arq 7.54.
- **Storage:** a Linux NAS host (Intel, 8 cores, 30 GB RAM, ZFS) reached over SFTP on 1 GbE LAN, plus Google Drive.
- **Measurements:** `scripts/measure.py` records wall time and peak RSS. Arq timings come from Arq's activity records.

Test datasets (all 3 generations each):

| Dataset | Content | Files / logical size per snapshot |
|---|---|---|
| `small` | synthetic home-like tree | small |
| `dev` | APFS clone of developer source trees | ~0.5 M files, ~360 GB |
| `gdrive` | mixed source tree | ~0.2 M files, ~15 GB |
| `home` | APFS clone of a macOS home folder without photos and credential stores | ~1.8 M files, ~830 GB (Arq: 991 GB scanned) |

## Arq 7 backups (source Mac → storage)

| Dataset | Gen | Target | Wall | Scanned | Uploaded (compressed) | Errors |
|---|---|---|---:|---|---|---|
| dev | 1 | SFTP | 727 s | 360.9 GB, 504 k files | 27.1 GB, 326 k objects | 1 (SFTP rename race, 8 threads) |
| dev | 2 | SFTP | 91 s | 361.2 GB, 507 k files | 75 MB | 0 |
| dev | 3 | SFTP | 111 s | 360.1 GB, 470 k files | 40 MB | 0 |
| dev | 4, after cutover to the purged set, validating | SFTP | 2,344 s | – | – | 0 |
| gdrive | 1 | Google Drive | 1,746 s | 14.7 GB, 195 k files | 6.45 GB, 166 k objects | 0 |
| gdrive | 2 | Google Drive | 60 s | 15.1 GB | 38 MB | 0 |
| gdrive | 3 | Google Drive | 40 s | 14.1 GB | 4 MB | 0 |
| home | 1 | SFTP | 4,523 s | 990.8 GB, 1.81 M files | 309.9 GB, 1.12 M objects | 1 (SFTP rename race, 4 threads) |
| home | 2 | SFTP | 1,239 s | 990.8 GB, 1.81 M files | 7.3 GB | 0 |
| home | 3 | SFTP | 111 s | 164.5 GB, 347 k files (FSEvents: changed folders only) | 40 MB | 0 |

Arq's Google Drive set transfers, all for the 6.7 GB `gdrive` set:

| Operation | Size | Wall | Rate |
|---|---|---:|---|
| Download | 6.74 GB | 616 s | ~11 MB/s |
| Upload of the purged set | 3.93 GB | 620 s | ~6 MB/s |
| Delete | 6.74 GB | 986 s | – |

A validating backup on Drive ran for more than 12 h on the 4 GB set.

## arq-purge (runs on the storage host unless noted)

| Dataset | Operation | Wall | Peak RSS | Result |
|---|---|---:|---:|---|
| dev, 1 snapshot | dry run | 480 s | 488 MB | – |
| dev, 2 snapshots | dry run | 434 s | 487 MB | – |
| dev, 3 snapshots | dry run | 425 s | 488 MB | – |
| dev, 3 snapshots | apply + verify, 0.1.0 pre-review | 801 s | 496 MB | 32.47 → 25.39 GB (old, broader rules) |
| dev, 3 snapshots | apply + verify + equivalence | 982 s | 507 MB | 32.47 → 27.69 GB, ground truth OK |
| dev, 3 snapshots | dry run with protected paths | 486 s | 512 MB | 4.58 GB would be freed, 0 conflicts |
| gdrive, 3 snapshots (on the Mac) | apply + verify | 38 s | 756 MB | 6.74 → 3.93 GB, ground truth OK |
| home, 3 snapshots | `--trees-only` conflict scan | 529 s | 1,121 MB | 3 protection conflicts |
| home, 3 snapshots | apply + verify + equivalence | *running* | | |

Profile, `gdrive` dry run under cProfile: about 80% of the time is the pure-Python tree codec, with 18 M field reads. About 20% is C work: HMAC, SHA-256, `pread`, AES and LZ4. The run is single-threaded.

## arq-purge after #5, #6 and #7, timed under an exclusive agent-coord lease (`dev`, 3 snapshots)

These runs used the storage host (8 cores, HDD-backed ZFS) with a 4-core lease. Three cores were kept free and a `bench` lock was held, so no other heavy job overlapped.

| Run | Wall | Peak RSS |
|---|---:|---:|
| Python dry run, shipped protected paths, `--jobs 1` | 511 s | 599 MB |
| Python dry run, shipped protected paths, `--jobs 4` | 405 s | 829 MB |
| Python dry run, rules only (default jobs) | 461 s | 831 MB |
| Go read-only dry run, rules only (identical report, 292 lines) | 268 s | 521 MB |
| Python apply + verify + equivalence, `--jobs 4` | 907 s | 844 MB |

**Correctness:** the same build's apply passed verification and the ground-truth check (every kept file in all 3 snapshots is content-identical).

**Partial re-pack:** #5's per-pack threshold kept 0 of the 655 source packs. Arq interleaves excluded and wanted data in nearly every pack. The repository-wide budget in #13 addresses this; its measurement is pending.

**Where the time goes:**
- The dry run reads all 28.9 GB of referenced data. The Go time (268 s, about 110 MB/s) is close to the HDD read limit, and Python adds about 200 s of CPU on top.
- The apply also rewrites everything when no packs are kept.
- restic's 57 s purge reads and writes only the packs it re-packs.

## Planned: comparison with other incremental backup tools

Same datasets and generations. Same storage host over SFTP, with Google Drive through rclone where a tool supports it.

Set `BENCH_HOST` to the storage SSH host and `BENCH_REMOTE_BASE` to the absolute
remote benchmark directory before running `bench/run_dataset.sh` or `bench/bench.py`.
For a prepared dataset, `python3 bench/bench.py TOOL DATASET` runs all three backups,
purge, and check. Add `--purge-only` to run just purge and check on an existing
repository, using the prepared rules without changing the source tree. Run only one
benchmark at a time; rows are appended to `bench/results.jsonl`.

- **Tools:** restic, rustic, borg and kopia.
- **Measured per tool:**
  - initial and incremental backup: time, peak RSS, stored size;
  - retroactive removal with the same rules: `restic rewrite` + `prune`, `borg recreate` + `compact`, `kopia snapshot fix remove-files` + maintenance;
  - repository check;
  - restore of every generation, verified against the ground-truth manifests.
