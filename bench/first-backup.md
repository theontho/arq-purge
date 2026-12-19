# First backup over SFTP (#3)

The full `dev` timings were 727 s for Arq, 3,709 s for restic, 8,019 s for
rustic, 3,211 s for Borg, and 17,859 s for Kopia. Arq scanned 360.9 GB and
uploaded 27.1 GB. Those runs overlapped other heavy jobs, and Kopia used no
compression. The follow-up below compares each tool with itself on a smaller
input; it is not a new speed ranking against Arq.

## Setup

On 2026-12-19, back up three existing source repositories under `dev/mac/src/`
subtrees read-only: 26,194,356,876 logical bytes, 78,766 regular files, and
1,736 symlinks. Use a fresh repository and cache for every trial. Time only the
first snapshot command, not repository setup, policy changes, size counting,
or cleanup. The local destination is APFS on the same M1 Pro Mac; the remote
destination is the same Linux NAS and ZFS pool as the original test. The NAS
link negotiated 1 GbE. The Mac used Wi-Fi (`en0`, idle RTT 2.92 ms mean,
1.99–5.14 ms range) during the restic and rustic trials. macOS logged a
switch to wired Ethernet (`en14`) at 21:36:40 UTC, after the last rustic
trial and before both Kopia SFTP trials. Compare each tool with its own
local control, not the Wi-Fi and wired SFTP rows as a tool ranking.

All trials ran serially under one Mac lease and one NAS lease (4 cores, 4 GiB
RAM, 2 cores headroom per host, and the `bench` lock on the NAS). The lock
excludes other jobs that take `bench`, not unrelated work. Go's `GOMAXPROCS`
and Rayon’s `RAYON_NUM_THREADS` were set to 4. No source or OS caches were
flushed. Each backup was bounded to 11 min except uncompressed Kopia over
SFTP (18 min 20 s). No Arq backup or plan was touched.

Tool versions: restic 0.20.0, rustic 0.12.0, Kopia 0.23.1. Borg uses its
own SSH protocol, not SFTP; no Borg or Arq timings were repeated for this
transport diagnostic.

## Measurements

Wall time comes from the Mac runner's start and exit observations (about
2 s resolution at exit). Mac CPU is average cores (`user + sys` CPU seconds
divided by wall time), with the median of process-tree CPU samples in
parentheses; 1.00 is one fully busy core. Samples were taken about every
2 s on both hosts. NAS receive rate and CPU are whole-host averages for
remote trials, so they include incidental activity. GB and MB/s are decimal;
repository size is apparent bytes, not ZFS physical allocation. All 12
completed trials reported the full 26.19 GB of logical source data. The
uncompressed Kopia SFTP trial hit its timer and was terminated; its
partial size is not a completed repository size.

| Tool | Repository / setting (run order) | Wall (s) | Repo (GB) | Mac cores avg (sample median) | NAS RX (MB/s) | NAS CPU |
|---|---|---:|---:|---:|---:|---:|
| restic | Local, default | 54.5 | 7.19 | 2.73 (2.88) | — | — |
| restic | SFTP, default (5) | 243.0 | 7.20 | 0.68 (0.60) | 31.2 | 10.3% |
| restic | SFTP, `sftp.connections=12` | 245.8 | 7.19 | 0.68 (0.59) | 30.9 | 6.1% |
| restic | SFTP, `sftp.connections=12`, repeat | 260.4 | 7.20 | 0.64 (0.43) | 29.2 | 14.5% |
| restic | SFTP, default (5), repeat | 316.9 | 7.20 | 0.54 (0.39) | 24.0 | 9.6% |
| rustic | Local, default | 60.8 | 7.18 | 3.89 (4.34) | — | — |
| rustic | SFTP, default | 384.1 | 7.25 | 0.68 (0.35) | 20.1 | 7.7% |
| rustic | SFTP, `connections=5` | 375.0 | 7.30 | 0.69 (0.21) | 20.8 | 23.8% |
| rustic | SFTP, `connections=12` | 376.9 | 7.30 | 0.69 (0.32) | 20.7 | 13.9% |
| Kopia | Local, default (uncompressed) | 47.4 | 21.65 | 1.80 (1.59) | — | — |
| Kopia | SFTP, default (uncompressed) | >1,100 (timeout) | 7.25 partial | 0.12 (0.10) | 7.0 | 12.8% |
| Kopia | Local, `zstd-fastest` | 49.1 | 7.16 | 2.42 (2.71) | — | — |
| Kopia | SFTP, `zstd-fastest` | 122.4 | 7.16 | 1.42 (1.11) | 61.9 | 24.6% |

## What the runs isolate

**The remote path, not source chunking, dominates elapsed time for restic
and rustic on this subset.** At nearly the same repository size, restic
went from 54.5 s locally to 243–317 s over SFTP (4.5–5.8×), and rustic
went from 60.8 s to 375–384 s (6.2–6.3×). The Mac used 2.73 and 3.89 cores
respectively on the local runs, but only 0.54–0.69 cores on those remote
runs. The NAS averaged 1.1–1.7% I/O wait on those remote runs and accepted
bursty physical writes (about 80–121 MB/s at the 95th percentile across
the RAID members, including parity and incidental traffic). There was no
sign of sustained whole-host CPU or bulk disk saturation. This does not
rule out latency for individual writes. These controls don't separate
Wi-Fi variability, SSH/SFTP request pacing, and NAS write latency, or
quantify how much contention contributed to the original full-set gap.

- **restic:** Leave `-o sftp.connections=5` at its default. In 0.20.0 this
  [limits backend operations](https://github.com/restic/restic/blob/v0.20.0/internal/backend/sftp/sftp.go)
  on one SFTP client; it did not create twelve SSH sessions (we observed
  one child SSH process in every restic SFTP trial). Both runs at 12
  fell between the runs at 5. The two defaults alone varied by 74 s, so
  this is not evidence that 12 improves the comparison.
- **rustic:** For the `opendal:sftp` profile in [`bench.py`](bench.py),
  `[repository.options] connections = "N"` is an
  [operation cap](https://docs.rs/crate/rustic_backend/0.8.0/source/src/opendal.rs),
  not a request for N SSH sessions. The default adds no Rustic cap to
  [OpenDAL's SFTP pool](https://docs.rs/crate/opendal-service-sftp/0.59.5/source/src/core.rs).
  The 5 and 12 caps were within 3% of the default and did not increase
  useful throughput materially. The default logged one retried connection
  acquisition timeout and still completed. Leave the cap unset and keep
  Rustic's default verification and compression.
- **Kopia:** Set `kopia policy set --global --compression zstd-fastest`
  before the first snapshot. Locally it cut repository size from 21.65
  to 7.16 GB (67% less) for about 2 s more wall time. On Ethernet, the
  compressed trial completed in 122 s while the uncompressed trial hit
  the 1,100 s cap (plus termination grace). The compressed run also
  achieved a much higher receive rate; one trial per setting cannot
  establish that compression alone caused the rate change. Kopia 0.23.1's
  [SFTP backend](https://github.com/kopia/kopia/blob/v0.23.1/repo/blob/sftp/sftp_storage.go)
  uses one reconnecting client and offers no session-count setting.
  `kopia snapshot create --parallel` controls file uploads, not SSH
  sessions; leave it at default for the comparison.

## Fair settings for the full comparison

Use the same verified **wired route** and NAS filesystem for every tool.
Take the benchmark lease on both hosts, run one tool at a time, and record
routes and background CPU/I/O during each trial; discard paired comparisons
if the route changes. Start from fresh repositories and per-run caches,
and repeat the first snapshot in alternating order. Report the wall
clock, logical bytes, stored bytes, CPU, errors/retries, and effective
settings. Keep restic and rustic at their measured SFTP defaults, enable
Kopia compression as above, and label Borg as native SSH, not SFTP. Do not
extrapolate these times to the full `dev` set, which has a different file
mix and compression ratio, or use them to explain the entire historical
gap to Arq.
