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

## Comparison with other incremental backup tools

The original #1 `dev` backup timings are historical Wi-Fi results (inferred;
#1 did not record the route). They are superseded as a comparison baseline by
the wired procedure below. See [the transport diagnostic](first-backup.md)
for the original numbers and the controlled subset trials.

The tools back up the same datasets and generations to the same storage host.
Restic, Rustic and Kopia use SFTP; Borg uses its native protocol over SSH.
Restic and Rustic keep their SFTP defaults. Kopia uses `zstd-fastest`.

Set `BENCH_HOST` to the storage SSH host and `BENCH_REMOTE_BASE` to the absolute
remote benchmark directory before running `bench/run_dataset.sh` or `bench/bench.py`.
For wired timings, also set `BENCH_WIRED_INTERFACE` to the wired interface and
run under a local `agent-coord` lease. Each timed command takes a storage-host
lease with the `bench` lock and checks the route once the remote lease is ready.
For a prepared dataset, run `python3 bench/bench.py TOOL DATASET --backup-only`
on a fresh repository, then use `--purge-only` to purge and check it without
changing the source tree. Run only one benchmark at a time; rows are appended
to `bench/results.jsonl`.

The purge phase times rewrite and space reclamation together. The check is
each tool's repository or snapshot check; fidelity compares the purged snapshot
listings to the expected Arq path set, not to full content restores.

### `dev`: wired re-run (#4)

Three generations, each about 361 GB logical before purge. The Mac and NAS each
had a 4-core, 4 GiB lease with two cores kept free; the NAS held the `bench` lock.
Each timing cell is elapsed seconds / peak RSS in MB. Repository sizes are decimal GB.

| Tool | Gen 1 | Gen 2 | Gen 3 | Purge | Check | Repo before → after |
|---|---:|---:|---:|---:|---:|---:|
| restic 0.20.0 | 618.9 / 350 | 35.8 / 235 | 34.3 / 221 | 50.2 / 216 | 2.4 / 155 | 27.24 → 25.26 |
| rustic 0.12.0 | 559.2 / 1,181 | 36.2 / 362 | 32.8 / 362 | 32.4 / 137 | 5.7 / 137 | 27.82 → 25.12 |
| Borg 1.4.5 | 1,561.9 / 596 | 67.5 / 392 | 56.4 / 349 | 121.3 / 193 | 78.4 / 137 | 30.90 → 26.73 |
| Kopia 0.23.1 | 599.4 / 1,370 | 12.0 / 369 | 9.3 / 204 | 16.7 / 539 | 4.1 / 253 | 26.49 → 26.47 |

All four checks exited zero. Fidelity exactly reproduced [the #2
report](fidelity-dev.md), including Kopia's filename-only limitations. The first
snapshots were faster than in #1 for all four tools; the route, load and Kopia
compression differed, so the change cannot be attributed to Ethernet alone.

### `home`: source preparation (#4)

The APFS clone copied the source tree, but macOS refused to copy extended
attributes on one directory. The directory's mode and child count matched;
there was no reported file-copy error.

No `home` backup timings are available yet. The driver stopped when the wired
route disappeared during the first extraction. The NAS-local extractor also
hit sustained memory throttling in its 10 GiB lease and was stopped. After
Ethernet was restored, the compact extractor was retried with an 8 GiB NAS
lease. It reached 7.4 GiB RSS and was blocked in cgroup memory-high throttling,
so the retry was stopped without a generation plan. No home backups ran over
Wi-Fi.

## Pack reuse and kept-pack proofs (#15, #16), timed under a lease (`dev`, 3 snapshots)

| Apply | Packs kept | Newly packed | Wall | Peak RSS | Read / written |
|---|---:|---:|---:|---:|---|
| Full re-pack (no reuse) | 0 | 9.2 GB | 907 s | 844 MB | – |
| Reuse, default threshold, before #16 | 409 (6.9 GB) | 2.4 GB | 962 s | 845 MB | – |
| Reuse, `--max-unused-total 5`, before #16 | 473 (8.5 GB) | 0.9 GB | 1,085 s | 909 MB | – |
| Reuse, default threshold, with #16 proofs | 409 (6.9 GB) | 2.4 GB | 852 s | 985 MB | 61.8 GB / 27.9 GB |
| Reuse, `--max-unused-total 5`, with #16 proofs | 473 (8.5 GB) | 0.9 GB | 837 s | 1,008 MB | 63.7 GB / 27.9 GB |

**Per-phase I/O at the default threshold:**

| Phase | Read | Written |
|---|---:|---:|
| Rewrite (includes 18.5 GB of standalone objects copied as-is) | 28.2 GB | 20.9 GB |
| Kept-pack copy and proof | 12.2 GB | 6.9 GB |
| Verification | 21.0 GB | – |
| Equivalence | 0.4 GB | – |

**Why arq-purge is slower than restic or rustic:**
- arq-purge writes a separate, verified copy so the original stays untouched for rollback. It reads the source once to authenticate it, writes the copy, then reads the copy back once to prove it, which is about 3× the data size in I/O.
- restic and rustic prune in place: they leave unchanged packs where they are and don't re-read what they wrote.
