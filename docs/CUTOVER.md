# Cutover runbook: replacing an Arq backup set with its purged copy

Use **copy mode only** (`--copy-mode copy`, the default). It creates a separate set
with the same plan UUID and keyset. Hardlink mode is unsuitable for cutover or an
independent rollback copy: it changes source link counts and ctime, and changes to
ownership, permissions or bytes affect both sets. A read-only snapshot normally
cannot accept links anyway.

The swap is manual. Arq's local `backupset.db` indexes the old packs. If those packs
disappear while the cache survives, later backups can reference missing objects.

Set `ARQ_PURGE_MANAGED_ROOTS` (colon-separated absolute paths) to every live Arq
storage location reachable from the machine running arq-purge, e.g. the NAS path the
SFTP storage writes to and any SMB mount of it. arq-purge then refuses to read them
as a rewrite source or write output there; Arq's own agent directory is always refused.

## Procedure

1. **Pause the plan in Arq BEFORE taking the source snapshot** and wait for any
   active backup or maintenance to finish. Keep the plan paused until cutover.
   Capture a filesystem snapshot and expose it at an unprotected read-only path
   `SNAP`. A rewrite of a snapshot cannot see backups added to the live set later.
2. **Dry-run and audit removal roots.** For example:
   `arq-purge rewrite --source-root SNAP --plan-uuid U --rules-file rules/purge-rules.txt --dry-run --manifest-out manifest.json --removed-report roots.jsonl --removed-report-descendants`.
   Keep both new private files outside backup roots. Review every authorization
   and bypassed path against the descendant report before proceeding.
   Without `--removed-report-descendants`, the private JSON lines report lists
   matched removal roots and explicitly dropped folders, largest first.
   Both modes include supplemental `authorization` rows for acknowledgements
   not otherwise listed (including error-only paths); these are not file counts.
   A removed directory loses everything below it. The optional descendant report
   includes those paths (also for dropped folders) and can be large. Entries
   distinguish live and deleted files and directories per folder and path;
   `snapshots` counts records, including equal timestamps. `dropped_folder`
   entries group records by historical root, not the current folder name.
   Unsupported dropped records cannot be inspected: protection and descendant
   reporting refuse them. Without either, their summary uses an unknown path
   and null sizes and dates. Do not sum overlapping size totals.
3. **Apply** the same reviewed rules with `--apply --copy-mode copy --output-root NEW`
   on the same storage, outside the live location. Strict content verification and
   source equivalence run before publication. Equivalence alone compares metadata
   and tree contents, not the bytes of referenced data, ACLs or xattrs.
4. **Stop Arq** (`sudo launchctl bootout system /Library/LaunchDaemons/com.haystacksoftware.arqagent.plist`).
5. **Mandatory pre-swap gate:** immediately before the swap run
   `arq-purge check-fresh --source-root SNAP --live-root LIVE --new-root NEW --plan-uuid U --rules-file rules/purge-rules.txt`.
   Repeat the exact reviewed rules, exclusions, folder drops, case mode, protections
   and overrides for every gate. Confirm all three printed roots: distinct parents
   of the plan directories. Keep all sets quiescent. Only names, file sizes and
   mtimes of records, folders, plan metadata and keyset history are compared
   between SNAP and LIVE; the managed live root is only listed and statted.
   NEW gets full strict storage/content verification **and** source equivalence
   against SNAP. On any failure, **do not swap**; resolve the cause and rebuild
   from a fresh frozen snapshot if the plan has changed.
6. Move `LIVE/U` aside (do not delete it) and move `NEW/U` into its place. Fix
   ownership and permissions for the Arq storage user (defaults: 0700/0600).
7. **Before restarting Arq or re-enabling the plan**, take a new read-only
   snapshot of the installed set at an unprotected path `INSTALLED`. Run
   `arq-purge verify --target-root INSTALLED --source-root SNAP --plan-uuid U --rules-file rules/purge-rules.txt --strict-storage`
   with the same reviewed options. On failure, keep the plan stopped and roll back.
8. **Drop the local cache for this plan only**: clear it in Arq or remove
   `/Library/Application Support/ArqAgent/cache.noindex/backups/<LOCATION_ID>/<PLAN_UUID>`.
9. Start Arq, resume the plan and run **Back Up and Validate**. Wait for completion.
10. Take a **fresh ZFS snapshot** of the installed set, or use an unprotected,
   quiescent read-only mount. Run `arq-purge verify --target-root FRESH --plan-uuid U`.
   Use a path outside protected locations: `verify` refuses managed paths even
   for reads. Do not use the pre-cutover snapshot. Restore historical files from
   several old snapshots in the Arq app.
11. **Mandatory restore gate:** use Arq to restore `Target.sparsebundle` from
    the purged set and independently from the original set at the same historical
    snapshot. Compare relative file inventories and hashes of all restored logical
    file bytes (including sparse files). Blob checks alone cannot establish correct
    hole reconstruction. Also test historical browser profiles, AI sessions,
    Documents and hand-saved history/recovery folders in `~/.cache`, including
    files no longer present today.
12. Only after validation, verification and restores succeed, retire the moved-aside
    original. Purged history is then permanently lost.

## Blob workers

`rewrite`, `verify` and `check-fresh` accept `--jobs N` (default: the smaller
of 4 and the CPU count). Use `--jobs 1` for synchronous reads. The setting
need not match between steps. Workers read and verify data, ACLs and xattrs;
the traversal commits results in order. New pack UUIDs and encryption IVs and
session keys are still random, not derived from worker timing.

At most 32 blobs and 64 MiB of stored content are queued, counting running
and completed work. A larger blob runs alone. This is not a total RAM limit:
allow for tree and object indexes, decrypt and decode buffers, and expansion
of compressed blobs. Large LZ4 and gzip decodes run one at a time.

## Partial repacking

Repeat the same limits for dry run, apply, `check-fresh` and strict `verify`.
`--max-unused-percent N` (integer 0–100, default 10) caps the unused fraction of
**each** copied pack. By default, packs touched by a removal (even a shared
reference) are re-packed or discarded. Other packs can retain pre-existing gaps
containing old data. Use `--max-unused-percent 0` to discard all gaps.

**`--max-unused-total N` (integer 0–100, off unless specified) allows removed
data to remain recoverable in copied packs.** No removed-only blob may be
referenced by an output record or tree. If a retained owner uses the exact same
blob descriptor, its range is live, not removed. The manifest and CLI warn when
removed bytes are retained. `pack_migration.kept_removed_bytes` counts unique
stored bytes of removed-only blobs, including trees, ACLs and xattrs. It is a
subset of `kept_dead_bytes`, which also includes pre-existing gaps.

Both caps apply, including at equality. For example, `--max-unused-percent 20
--max-unused-total 5` allows up to 20% dead bytes in any copied pack and 5%
across **all output pack bytes** (including new packs, excluding unpacked
objects and metadata). `--max-unused-total 0` allows no dead bytes. After the
per-pack and safety checks, the planner re-packs the highest dead fractions
first, breaking ties by source path. Moving a blob forces re-packing the tree
packs referring to it, up to the snapshot roots. The planner counts only packed
live data, ACLs, xattrs and trees in kept packs toward its live-byte estimate:
new trees may shrink or deduplicate, so the actual fraction may be lower. It
checks the limit again against output sizes. When a dropped record cannot be
inspected, no packs are reused.

The dry-run summary and `pack_migration.dead_fraction_histogram` show the
source packs referenced by retained or removed nodes, before re-packing. For
each nonempty bucket, `through_percent` is the inclusive upper bound (0, 1, 5,
10, 25, 50, 75, 100); counts and stored/dead bytes are not cumulative. A source
range used by a retained path counts as live here even if it will move. A pack
used only by removed nodes is entirely dead and discarded. `packs_with_removals`
counts packs touched by removed nodes, including shared ranges.

`pack_migration.move_reason_counts` and the dry-run summary give one primary
reason per referenced pack not kept, including discarded `removed_only` packs.
For example, `over_threshold` takes precedence over `touched_by_removal`;
`budget` is a direct eviction under the total cap. Even a 0%-dead pack can
be touched by a removal through a shared range, contain a tree that must
change (`tree_changed`), or refer to another pack that moves (`dependency`).
If an unsupported record or invalid removed path prevents planning, the
reason applies to the entire pack inventory instead.

Snapshot-style copies can leave source packs hardlinked to files outside the
plan. This alone does not prevent reuse. For multiply linked packs, the
planner checks every object name in the plan, including unpacked and
removed-only objects. It re-packs if it cannot establish a unique name for
the inode (`inode_alias`). Keep the source and all its links quiescent.

Strict verification rejects orphans and new gaps. To accept any gap it needs
`--source-root SNAP` and the reviewed rules: the same source pack must be
eligible, have the same live ranges, and match byte for byte. `verify
--max-unused-total N` implies `--strict-storage`. Target-only strict verification
rejects **all** gaps. The normal non-strict check after Arq has resumed still
measures rather than rejects dead bytes.

During apply, the rewrite authenticates every retained data, ACL and xattr
blob. For kept packs it reads back the staged copy, matching those raw ranges
by SHA-256 and comparing all other bytes directly with the versioned source.
Only matching descriptors can reuse the decoded lengths. Trees, records and
newly packed blobs still receive full verification. Immediately before publication
both source and staged file versions (device, inode, size, mtime and ctime) must
still match. Proofs are not persisted: `verify` and `check-fresh` always read
and authenticate every referenced blob.

Manifest `phase_io` reports logical `bytes_read` and `bytes_written` for
`rewrite` (including planning, records and metadata), `kept_pack_copy` (including
staged readback and gap checks), `verification` and `equivalence`. Source bytes
forwarded from rewrite to a kept pack count as one rewrite read and one copy
write. Kernel copies count in both directions; hardlinks transfer no contents.
Dry runs count actual reads, not projected writes.

In the manifest, `migrated_packed_bytes` plus `output_tree_bytes` counts newly
packed bytes. `kept_pack_bytes` includes `kept_dead_bytes`; add kept and unpacked
bytes to new pack bytes for total object storage. Kept packs are independent
copies, never hardlinks. On apply, `copy_file_range_bytes` counts kernel copies
(which may or may not share storage) and `buffered_copy_bytes` counts ordinary
copies. These are not measurements of physical disk writes. Allow space for the
whole output even if little is re-packed.

## Choosing rules

Review even the conservative core, especially VM disks and build outputs. The separate
`rules/purge-rules-aggressive.txt` is opt-in via a second `--rules-file`; it can
remove personal data and credentials. Rules are UTF-8, LF or CRLF, one per line.
Matching uses NFC copies of components; canonically equivalent names match together,
but stored names are unchanged. Matching is case-sensitive unless `--case-insensitive`
is supplied; that mode maps dotted and dotless I to `i` and uses Unicode casefold
(so e.g. `ß` and `ss` match). `?` consumes one NFC code point in sensitive mode
and is rejected in insensitive mode; `*` and `**` remain available. Both modes
reject bracket expressions, bare CR, BOMs (including embedded U+FEFF) and outer
whitespace on non-comment rules. A removal or override at or below siblings with
equivalent names aborts, even if the colliding parent directories are retained.

The CLI protects the shipped `rules/protected-paths.txt` by default. Add patterns
with repeated `--protect-file PATH`; `--no-default-protect` disables only the shipped
list. Each protection file must have at least one active pattern. These use
the same glob syntax as exclusions. Protection covers the matching
path and everything below it. Rewrite and source comparison walk removed trees,
including dropped folders, to detect protected descendants even without a report.
Target-only verification cannot detect missing history: supply `--source-root`.
If a removal conflicts, narrow the rules or explicitly authorize the exact removal
root, e.g. `--allow-protected-removal '/Users/mac/Documents/x/node_modules'`.
This repeatable option requires an absolute, wildcard-free path with the exact
stored spelling, **without** normalization or case folding. It acknowledges the
root and its protected ancestors. Each independently protected descendant, e.g.
`Target.sparsebundle` inside that `node_modules`, needs its own acknowledgement
in addition to the removal root. A second bundle nested inside the first needs
its own acknowledgement even if the same rule protects both. A continuous
recursive match such as `/base/**` remains one protection.
The separate `--allow-protected-removal-pattern`
accepts globs; **one pattern can authorize many removals, including nested ones**.
All authorizations apply across snapshots and folders. Review the manifest's
`allow_protected_removal`, `allow_protected_removal_patterns`, `allowed_removal_roots`
and `bypassed_protected_paths`, and the report's `allowed_by` and
`bypassed_protected_paths`.

Protected historical record errors are kept with a warning unless authorized at
the matching removal ancestor and any independent protected paths. Directory
errors that could contain anchored protected paths are also protected. Stored
nodes and other errors can establish a protected descendant, but authorizations
must use the error's exact spelling. If an error omits its type, a unique stored
node supplies it. Target-only verification warns rather than rejects when a
removed descendant could have justified retaining an error. Source comparison
checks the exact retained list. For a dropped folder, an unresolved conflict
even in error-only history aborts.
Python callers supply `protected_patterns` explicitly to `RuleSet.from_patterns`.
`arq_purge.verify.check_fresh` is the complete Python gate and raises on failure;
`storage.check_distinct_roots_and_live_inventory` checks only identity and inventory.

The tool works on local filesystems. Cloud storage would require a full download,
rewrite and re-upload.
