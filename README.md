# arq-purge

> [!CAUTION]
> **This is alpha software that rewrites backup history. Used wrongly, it can permanently delete data from your backups.**
>
> - **It has NOT been tested on a real, long-lived backup set.** It has only been tested on synthetic data and on fresh test backup sets that Arq wrote during testing (details below). Years-old sets written by older Arq versions, sets of many terabytes, and sets with hundreds of snapshots are untested.
> - **A purge is permanent once you delete the original.** Anything a rule matches disappears from *every* snapshot, including files that exist nowhere else any more.
> - **Never run it against the only copy of your backups.** Keep the original set intact and independently recoverable until you have restored and checked the files you care about from the purged copy.
> - This is an independent project. It is **not affiliated with or endorsed by Haystack Software**, the makers of Arq. It works from the published Arq 7 data format and observed behaviour, and an Arq update could change either.
>
> You use it entirely at your own risk (see the [MIT license](LICENSE): no warranty).

`arq-purge` retroactively removes paths that you have since excluded, like build products, caches, VM images and `node_modules`, from **all historical snapshots** of an [Arq 7](https://www.arqbackup.com/) backup set. It is similar in spirit to `restic rewrite`. Arq can exclude paths from future backups, but it has no way to remove data that is already in older snapshots.

## How it works

- **It never modifies the source set.** It reads an Arq 7 backup set from a quiescent copy or filesystem snapshot. It writes a **new, separate set** with the same plan UUID, folder UUIDs and keyset, containing the snapshots with the matched paths removed.
- **By default packs touched by a removal are re-packed or discarded.** Other packs can be copied unchanged if at most 10% of each pack is unused. This can retain old, unreferenced data from snapshots Arq already deleted. Use `--max-unused-percent 0` to reclaim all unreferenced space.
- **Opt-in `--max-unused-total PERCENT` can leave removed data recoverable** as unreferenced bytes. It caps all unused bytes as a percentage of output pack bytes, in addition to the per-pack limit. Check the dry-run histogram and `pack_migration.kept_removed_bytes`. Repeat both limits for apply, `check-fresh` and strict `verify` with `--source-root`. [How partial repacking works](docs/CUTOVER.md#partial-repacking).
- **Dry run is the default.** A dry run reports what would be removed (`--removed-report`, optionally with every removed descendant) and how much storage would be freed. `--apply` writes the new set into a fresh output directory.
- **The output is verified before it is published.** Every written object is checked:
  - decrypted and its hash checked;
  - tree structure and pack layout checked strictly;
  - file sizes checked against their content.

  Then a **source-equivalence** check confirms that every snapshot of the output equals the original snapshot minus exactly the rule matches. Errors are kept unless they belong to removed paths. Only then is the output renamed into place.
- **Protected paths fail closed.** A shipped list ([`rules/protected-paths.txt`](rules/protected-paths.txt)) covers:
  - browser profiles;
  - AI-assistant session logs;
  - Documents, Desktop, Pictures, Movies and Music;
  - `.ssh` and `.gnupg`;
  - sparse bundles named `Target.sparsebundle`.

  If any removal would delete, contain or sit inside a protected path, the run fails and nothing is published. All conflicts are listed in one run (`--conflicts-report`). Each removal you still want needs its own exact `--allow-protected-removal PATH`, which is recorded in the manifest.
- **Rules are conservative.** [`rules/purge-rules.txt`](rules/purge-rules.txt) contains only directory rules (a trailing `/`), so a file that happens to share a name is never matched. Broader rules are opt-in in [`rules/purge-rules-aggressive.txt`](rules/purge-rules-aggressive.txt). Bracket expressions, ambiguous Unicode and invisible characters are rejected, and Unicode names are matched after NFC normalization. Read every rule before using it: a removed directory takes everything below it with it.
- **Replacing the live set is a manual step.** It is described in [docs/CUTOVER.md](docs/CUTOVER.md):
  - pause the plan before snapshotting;
  - run the `check-fresh` gate;
  - swap the sets;
  - clear Arq's cache;
  - run "Back Up and Validate";
  - restore-test before deleting the original.

## Install and use

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/). Runs on macOS and Linux.

```sh
git clone https://github.com/theontho/arq-purge && cd arq-purge
uv sync
# Dry run against a read-only snapshot of the storage location (password prompted, or --password-stdin)
uv run arq-purge rewrite --source-root SNAP --plan-uuid PLAN_UUID \
    --rules-file rules/purge-rules.txt \
    --removed-report roots.jsonl --removed-report-descendants --manifest-out manifest.json \
    --conflicts-report conflicts.jsonl
# Apply into a NEW directory on the same storage (verification runs before publishing)
uv run arq-purge rewrite ... --apply --output-root NEW
uv run arq-purge verify --target-root NEW --source-root SNAP --plan-uuid PLAN_UUID --rules-file ... --strict-storage
```

The rules are absolute paths of the backed-up Mac (`/Users/*/...`). Set `ARQ_PURGE_MANAGED_ROOTS` to the live storage paths on the machine running the tool, so it refuses to touch them. See `arq-purge --help` and [docs/CUTOVER.md](docs/CUTOVER.md).

## What has been tested (as of v0.1.0a1)

### Automated

255 tests run on synthetic Arq 7 sets generated by the test suite. They cover:
- encrypted and unencrypted sets;
- tree versions 1–4;
- packed, large-pack and unpacked objects;
- ACLs, xattrs, symlinks, deleted entries and record errors;
- the protected-path and override cases;
- Unicode and case-folding edge cases;
- corruption and concurrent-modification detection;
- staging and publication safety.

The code is type-checked with `mypy --strict` (no `Any`) and linted with ruff. The development included four adversarial data-integrity review rounds, and every finding was fixed before this release.

### Real Arq-written test sets

All of these were written by Arq 7.54 on macOS, encrypted, with test passwords. Ground truth is a sha256 manifest of every file on disk at each generation. After the purge, every kept file in every snapshot was decrypted and compared against it, and against what Arq had actually stored in the original set.

| Test set | Target | Size | Result |
|---|---|---|---|
| Small synthetic home tree, 3 generations | SFTP to a Linux NAS | small | Purged, cut over, then Arq "Back Up and Validate": 0 errors. Ground truth OK. |
| Clone of developer source trees, 3 generations | SFTP to a Linux NAS | ~0.5 M files and ~360 GB logical per snapshot, 32.5 GB stored | Purged on the NAS host (8 cores, 30 GB RAM): 16 min, ~510 MB peak RAM, 32.5 → 27.7 GB. All 3 snapshots ground-truth identical. Earlier build: cut over, then Arq validating backup with 0 errors. |
| Same, with the protected-paths check | SFTP to a Linux NAS | same | Dry run: no conflicts, 862 directories removed, 4.6 GB freed. |
| Small mixed tree, 3 generations | **Google Drive** | 6.7 GB stored | Downloaded through Arq, purged (38 s, 6.7 → 3.9 GB, ground truth OK), original deleted from Drive, purged set uploaded through Arq, then adopted by Arq. A post-adoption "Back Up and Validate" was still running at release time. |
| Clone of a whole macOS home folder, minus photos and all credential stores, 3 generations | SFTP to a Linux NAS | ~1.8 M files and ~830 GB logical per snapshot, ~310 GB stored | The protected-paths check stopped the first purge attempt on **3 real conflicts**: `node_modules` inside AI-tool folders. That's the intended behaviour. A conflicts-only run took 9 min and 1.1 GB RAM. The full purge and ground-truth check were **in progress** at release time. |

Peak memory depends on the number of unique objects, not on the number of snapshots: about 500 MB for 1, 2 and 3 snapshots of the 360 GB set.

### Not tested yet

- Any real, long-lived backup set: years of history, older Arq versions or older keysets, multiple terabytes, more than 100 snapshots.
- Arq versions other than 7.54, Arq for Windows, and storage targets other than SFTP and Google Drive (S3, B2, Wasabi, local disks, ...).
- Restoring sparse files (for example sparse bundles) from a purged set through Arq. Their blobs are verified, but no actual restore has been demonstrated.

## Storage targets in practice

The backup format is the same everywhere, so the tool and its checks are identical. The differences are in how the data gets to and from the tool.

**SFTP / NAS / local disks**
- Run `arq-purge` on the storage host against a read-only filesystem snapshot, for example ZFS. Write the output next to the original on the same storage.
- The swap is a directory rename, and rollback is instant because the original stays next to the copy.
- Arq's own "Back Up and Validate" after cutover is practical: about 40 min for the 360 GB test set.
- Arq's SFTP uploader occasionally hits a rename race under load: one error at 8 threads in one test, and one at 4 threads in another. Arq then skips cleanup for that run. 4 threads was mostly reliable.

**Google Drive (and other cloud targets that you cannot mount)**
- An Arq plan cannot be pointed at a second copy of its set. The tested path was:
  1. Download the whole set through Arq.
  2. Purge locally.
  3. **Delete the original set from Drive.**
  4. Upload the purged set through Arq.
  5. Adopt it in Arq.

  From step 3 until the upload finishes, **Drive has no copy**: only your local download does. Keep that download until the new set has been validated.
- **Speed:**
  - Arq's Google Drive transfer was limited by per-file latency, about 4 MB/s regardless of bandwidth. Google also caps uploads at about 750 GB per day. A multi-terabyte set therefore means days of download, then days of upload, with the plan paused throughout.
  - Arq's "Back Up and Validate" on Drive was extremely slow: more than 12 hours for a ~4 GB test set. Verify the purged set locally with `arq-purge verify` *before* uploading, and treat that as the main check.
- The test harness drove download, upload and adoption through Arq's **undocumented local agent API** (`scripts/arqagent_api.py`; the shared secret it needs is not included). Whether the Arq app offers equivalent actions in its UI was not verified.

## Repository layout

- `arq_purge/`: the tool (CLI: `inspect`, `rewrite`, `verify`, `check-fresh`, `generate-synthetic`).
- `rules/`:
  - the conservative core rules;
  - the opt-in aggressive rules;
  - the protected paths.
- `docs/CUTOVER.md`: the runbook for replacing a live set.
- `tests/`: the synthetic test suite.
- `scripts/`: the machine-specific harness used for the real-Arq tests (see [scripts/README.md](scripts/README.md)). It is provided for transparency and is not needed to use the tool.

## Related

- [arq-browser](https://github.com/theontho/arq-browser): a read-only local web browser and bloat analyzer for Arq 7 backup sets, built on this package's reader. Use it to see what is taking space before deciding what to purge.

## License

MIT. See [LICENSE](LICENSE). Arq is a trademark of Haystack Software, which has no involvement in this project.
