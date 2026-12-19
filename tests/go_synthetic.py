"""Fixtures for the Go differential test and many-snapshot comparison.

The generate-synthetic CLI only offers v3 and v4. Use the same writer directly
for the older trees (which cannot all store the CLI dataset's large packs).
"""

import argparse
import os
from pathlib import Path
from typing import cast

from arq_purge.crypto import Arq7KeySet
from arq_purge.format import decode_record_object, encode_backup_record
from arq_purge.model import TreeVersion
from arq_purge.synthetic import (
    MAIN_FOLDER_UUID,
    STRAY_DMG_FOLDER_UUID,
    BuiltSyntheticBackup,
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
)


def set_float_dates(built: BuiltSyntheticBackup) -> None:
    # The writer uses integer timestamps for filenames and POSIX node times.
    # Change just the JSON creationDate, then re-authenticate the record.
    keys = None
    if built.password is not None:
        key_file = built.root / built.plan_uuid / "encryptedkeyset.dat"
        keys = Arq7KeySet.from_encrypted_bytes(key_file.read_bytes(), built.password)
    for paths in built.record_paths.values():
        for i, path in enumerate(paths):
            obj = decode_record_object(path.read_bytes(), keys)
            obj["creationDate"] = 1e16 if i == len(paths) - 1 else 1700000000.25 + i
            path.write_bytes(encode_backup_record(obj, keys))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--tree-version", type=int, choices=range(1, 5), required=True)
    parser.add_argument("--snapshots", type=int, default=4)
    parser.add_argument("--password-env")
    args = parser.parse_args()
    password = os.environ[args.password_env] if args.password_env else None
    version = cast(TreeVersion, args.tree_version)
    shared = SyntheticDirSpec(
        children=(
            ("Cafe\u0301", SyntheticDirSpec(children=(("data", SyntheticFileSpec(b"cache")),))),
            ("wt-taxes", SyntheticFileSpec(b"keep", storage="standardobjects", compression=1)),
            ("nested.tmp", SyntheticFileSpec(b"old", deleted=True)),
            ("source", SyntheticFileSpec((b"first", b"second"), compression=0)),
        )
    )
    snapshots = tuple(
        SyntheticSnapshotSpec(
            creation_date=1700000000 + i,
            is_complete=i % 3 != 0,
            root=SyntheticDirSpec(
                children=(
                    ("project", shared),
                    ("other", shared),
                    (
                        "wt-build",
                        SyntheticDirSpec(children=(("inside.tmp", SyntheticFileSpec(b"a")),)),
                    ),
                    ("log.tmp", SyntheticFileSpec(b"x" * (i % 19), deleted=i % 2 == 0)),
                    ("current", SyntheticFileSpec(str(i // 2).encode())),
                )
            ),
        )
        for i in range(args.snapshots)
    )
    folders = [SyntheticFolderSpec(MAIN_FOLDER_UUID, "/Users/demo", "demo", snapshots)]
    if version < 3:
        folders.append(
            SyntheticFolderSpec(STRAY_DMG_FOLDER_UUID, "/Users/second", "second", snapshots[:1])
        )
    built = build_synthetic_backup(
        args.output_root,
        SyntheticBackupSpec(
            folders=tuple(folders),
            tree_version=version,
            blob_identifier_type=1 if version == 1 else 2,
            is_encrypted=password is not None,
            password=password,
        ),
    )
    if version < 3:
        set_float_dates(built)


if __name__ == "__main__":
    main()
