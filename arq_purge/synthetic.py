"""Synthetic Arq 7 backup set builder strictly for testing and demos."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, TypeAlias

from .blobs import PackConfig, PackWriter
from .crypto import Arq7KeySet, compute_blob_identifier, encrypt_arqo
from .errors import ArqFormatError, ArqInvalidPasswordError, ArqSafetyError
from .format import (
    BinaryWriter,
    compress_arq,
    encode_backup_config,
    encode_backup_folder,
    encode_backup_record,
    encode_tree,
    lz4_compress_arq,
)
from .model import (
    BlobIdType,
    BlobLoc,
    CompressionType,
    JsonObject,
    JsonValue,
    Node,
    NodeV4Ext,
    SparseHole,
    Tree,
    TreeVersion,
)
from .storage import (
    cleanup_staging_dir,
    create_private_staging_dir,
    publish_staging_dir,
    stage_bytes,
    validate_component,
)

BlobStorageKind: TypeAlias = Literal["blobpack", "largeblobpack", "standardobjects"]

DEFAULT_PLAN_UUID = "11111111-2222-3333-4444-555555555555"
MAIN_FOLDER_UUID = "aaaaaaaa-1111-2222-3333-444444444444"
STRAY_DMG_FOLDER_UUID = "bbbbbbbb-1111-2222-3333-444444444444"

SNAPSHOT_2022_TS = 1650000000
SNAPSHOT_2024_TS = 1715000000
SNAPSHOT_2026_TS = 1775000000


def encode_xattr_set(attrs: tuple[tuple[str, bytes], ...]) -> bytes:
    """Encode an Arq XAttrSetV002 blob compatible with official arq_restore."""
    writer = BinaryWriter()
    writer.count(len(attrs))
    for name, value in attrs:
        writer.string(name)
        writer.data(value)
    return b"XAttrSetV002" + writer.finish()


@dataclass(frozen=True, slots=True)
class SyntheticFileSpec:
    data: bytes | tuple[bytes, ...]
    storage: BlobStorageKind = "blobpack"
    compression: CompressionType = 2
    deleted: bool = False
    xattrs: tuple[bytes, ...] = ()
    acl: bytes | None = None
    mode: int = 0o100644
    mtime_sec: int = SNAPSHOT_2024_TS
    v4_ext: NodeV4Ext | None = None


@dataclass(frozen=True, slots=True)
class SyntheticDirSpec:
    children: tuple[tuple[str, SyntheticFileSpec | SyntheticDirSpec], ...] = ()
    deleted: bool = False
    xattrs: tuple[bytes, ...] = ()
    acl: bytes | None = None
    mode: int = 0o040755
    mtime_sec: int = SNAPSHOT_2024_TS
    v4_ext: NodeV4Ext | None = None


@dataclass(frozen=True, slots=True)
class SyntheticSnapshotSpec:
    creation_date: int
    root: SyntheticDirSpec
    is_complete: bool = True
    record_version: Literal[100, 101] = 101
    errors: tuple[JsonObject, ...] = ()
    root_acl: bytes | None = None
    root_xattrs: tuple[bytes, ...] = ()


@dataclass(frozen=True, slots=True)
class SyntheticFolderSpec:
    folder_uuid: str
    local_path: str
    name: str
    snapshots: tuple[SyntheticSnapshotSpec, ...]
    storage_class: str | None = "STANDARD"


@dataclass(frozen=True, slots=True)
class SyntheticBackupSpec:
    folders: tuple[SyntheticFolderSpec, ...]
    plan_uuid: str = DEFAULT_PLAN_UUID
    backup_name: str = "Synthetic Test Backup"
    computer_name: str = "synthetic-mac"
    is_encrypted: bool = True
    password: str | None = field(default="test-arq-pass", repr=False)
    tree_version: TreeVersion = 3
    blob_identifier_type: BlobIdType = 2
    include_keyset_history: bool = True
    orphan_files: tuple[tuple[str, bytes], ...] = ()
    additional_unpacked_dirs: tuple[str, ...] = ()
    pack_config: PackConfig = field(default_factory=PackConfig)


@dataclass(frozen=True, slots=True)
class BuiltSyntheticBackup:
    root: Path
    plan_uuid: str
    password: str | None = field(repr=False)
    is_encrypted: bool
    tree_version: TreeVersion
    blob_identifier_type: BlobIdType
    folder_uuids: dict[str, str]
    folders: tuple[SyntheticFolderSpec, ...]
    record_paths: dict[str, tuple[Path, ...]]


def _blob_loc_to_json(loc: BlobLoc) -> JsonObject:
    result: JsonObject = {
        "blobIdentifier": loc.blob_identifier,
        "isPacked": loc.is_packed,
        "relativePath": loc.relative_path,
        "offset": loc.offset,
        "length": loc.length,
        "stretchEncryptionKey": loc.stretch_encryption_key,
        "compressionType": loc.compression_type,
    }
    if loc.is_large_pack:
        result["isLargePack"] = True
    return result


class _SyntheticWriter:
    def __init__(self, staging: Path, spec: SyntheticBackupSpec, keyset: Arq7KeySet | None) -> None:
        self.staging = staging
        self.spec = spec
        self.keyset = keyset
        self.blob_packs = PackWriter(staging, spec.plan_uuid, "blobpacks", spec.pack_config)
        self.large_packs = PackWriter(staging, spec.plan_uuid, "largeblobpacks", spec.pack_config)
        self.tree_packs = PackWriter(staging, spec.plan_uuid, "treepacks", spec.pack_config)
        self._blob_cache: dict[tuple[BlobStorageKind, CompressionType, str], BlobLoc] = {}
        self._tree_cache: dict[str, BlobLoc] = {}

    def _blob_id(self, plaintext: bytes) -> str:
        salt = self.keyset.blob_id_salt if self.keyset is not None else b""
        return compute_blob_identifier(plaintext, self.spec.blob_identifier_type, salt)

    def write_blob(
        self,
        plaintext: bytes,
        storage: BlobStorageKind,
        compression: CompressionType,
    ) -> BlobLoc:
        if self.spec.tree_version == 1 and storage == "largeblobpack":
            raise ArqFormatError("Tree v1 cannot represent large packs")
        blob_id = self._blob_id(plaintext)
        cache_key = (storage, compression, blob_id)
        cached = self._blob_cache.get(cache_key)
        if cached is not None:
            return cached
        compressed = compress_arq(plaintext, compression)
        raw = encrypt_arqo(compressed, self.keyset) if self.keyset is not None else compressed
        if storage == "standardobjects":
            parts = (self.spec.plan_uuid, "standardobjects", blob_id[:2], blob_id)
            stage_bytes(self.staging, parts, raw)
            loc = BlobLoc(
                blob_identifier=blob_id,
                is_packed=False,
                is_large_pack=False,
                relative_path="/" + "/".join(parts),
                offset=0,
                length=len(raw),
                stretch_encryption_key=True,
                compression_type=compression,
            )
        else:
            is_large = storage == "largeblobpack"
            writer = self.large_packs if is_large else self.blob_packs
            rel_path, offset, length = writer.append(raw)
            loc = BlobLoc(
                blob_identifier=blob_id,
                is_packed=True,
                is_large_pack=is_large,
                relative_path=rel_path,
                offset=offset,
                length=length,
                stretch_encryption_key=True,
                compression_type=compression,
            )
        self._blob_cache[cache_key] = loc
        return loc

    def write_tree_bytes(self, tree: Tree) -> BlobLoc:
        plaintext = encode_tree(tree)
        tree_id = self._blob_id(plaintext)
        cached = self._tree_cache.get(tree_id)
        if cached is not None:
            return cached
        compressed = lz4_compress_arq(plaintext)
        raw = encrypt_arqo(compressed, self.keyset) if self.keyset is not None else compressed
        rel_path, offset, length = self.tree_packs.append(raw)
        loc = BlobLoc(
            blob_identifier=tree_id,
            is_packed=True,
            is_large_pack=False,
            relative_path=rel_path,
            offset=offset,
            length=length,
            stretch_encryption_key=True,
            compression_type=2,
        )
        self._tree_cache[tree_id] = loc
        return loc

    def _resolve_v4_ext(self, supplied: NodeV4Ext | None) -> NodeV4Ext | None:
        if self.spec.tree_version == 4:
            return supplied if supplied is not None else NodeV4Ext()
        if supplied is not None:
            raise ArqFormatError("v4_ext is only supported for Tree version 4")
        return None

    def build_file_node(self, file_spec: SyntheticFileSpec) -> Node:
        chunks = (file_spec.data,) if isinstance(file_spec.data, bytes) else file_spec.data
        data_locs = tuple(
            self.write_blob(chunk, file_spec.storage, file_spec.compression) for chunk in chunks
        )
        xattr_locs = tuple(self.write_blob(xattr, "blobpack", 2) for xattr in file_spec.xattrs)
        acl_loc = (
            self.write_blob(file_spec.acl, "blobpack", 2) if file_spec.acl is not None else None
        )
        v4_ext = self._resolve_v4_ext(file_spec.v4_ext)
        if v4_ext is not None and v4_ext.is_sparse and v4_ext.sparse_logical_size > 0:
            item_size = v4_ext.sparse_logical_size
        else:
            item_size = sum(len(chunk) for chunk in chunks)
        return Node(
            is_tree=False,
            tree_blob_loc=None,
            computer_os_type=1,
            data_blob_locs=data_locs,
            acl_blob_loc=acl_loc,
            xattrs_blob_locs=xattr_locs,
            item_size=item_size,
            contained_files_count=0,
            modification_time_sec=file_spec.mtime_sec,
            change_time_sec=file_spec.mtime_sec,
            creation_time_sec=file_spec.mtime_sec,
            user_name="mac",
            group_name="staff",
            deleted=file_spec.deleted,
            mac_st_mode=file_spec.mode,
            mac_st_nlink=1,
            v4_ext=v4_ext,
        )

    def build_dir_tree(self, dir_spec: SyntheticDirSpec) -> tuple[BlobLoc, int, int]:
        child_nodes: list[tuple[str, Node]] = []
        total_size = 0
        total_files = 0
        for name, child in dir_spec.children:
            if isinstance(child, SyntheticFileSpec):
                node = self.build_file_node(child)
            else:
                node = self.build_dir_node(child)
            child_nodes.append((name, node))
            if not node.deleted:
                total_size += node.item_size
                total_files += node.contained_files_count if node.is_tree else 1
        tree = Tree(self.spec.tree_version, tuple(child_nodes))
        loc = self.write_tree_bytes(tree)
        return loc, total_size, total_files

    def build_dir_node(self, dir_spec: SyntheticDirSpec) -> Node:
        tree_loc, total_size, total_files = self.build_dir_tree(dir_spec)
        xattr_locs = tuple(self.write_blob(xattr, "blobpack", 2) for xattr in dir_spec.xattrs)
        acl_loc = self.write_blob(dir_spec.acl, "blobpack", 2) if dir_spec.acl is not None else None
        v4_ext = self._resolve_v4_ext(dir_spec.v4_ext)
        return Node(
            is_tree=True,
            tree_blob_loc=tree_loc,
            computer_os_type=1,
            data_blob_locs=(),
            acl_blob_loc=acl_loc,
            xattrs_blob_locs=xattr_locs,
            item_size=total_size,
            contained_files_count=total_files,
            modification_time_sec=dir_spec.mtime_sec,
            change_time_sec=dir_spec.mtime_sec,
            creation_time_sec=dir_spec.mtime_sec,
            user_name="mac",
            group_name="staff",
            deleted=dir_spec.deleted,
            mac_st_mode=dir_spec.mode,
            mac_st_nlink=2,
            v4_ext=v4_ext,
        )

    def finalize(self) -> None:
        self.blob_packs.finalize()
        self.large_packs.finalize()
        self.tree_packs.finalize()

    def abort(self) -> None:
        self.blob_packs.abort()
        self.large_packs.abort()
        self.tree_packs.abort()


def build_synthetic_backup(root: Path, spec: SyntheticBackupSpec) -> BuiltSyntheticBackup:
    """Build an artificial Arq 7 backup set inside a new unmanaged directory."""
    validate_component(spec.plan_uuid)
    for extra in spec.additional_unpacked_dirs:
        validate_component(extra)
    for folder in spec.folders:
        validate_component(folder.folder_uuid)

    keyset: Arq7KeySet | None = None
    if spec.is_encrypted:
        if spec.password is None:
            raise ArqInvalidPasswordError("Encrypted synthetic backup requires a password")
        keyset = Arq7KeySet(
            encryption_key=secrets.token_bytes(32),
            hmac_key=secrets.token_bytes(32),
            blob_id_salt=secrets.token_bytes(32),
        )

    staging = create_private_staging_dir(root)
    published = False
    try:
        if root.exists() or root.is_symlink():
            raise ArqSafetyError("Synthetic output root already exists")

        config_obj: JsonObject = {
            "backupName": spec.backup_name,
            "computerName": spec.computer_name,
            "isEncrypted": spec.is_encrypted,
            "blobIdentifierType": spec.blob_identifier_type,
        }
        if spec.additional_unpacked_dirs:
            extras: list[JsonValue] = list(spec.additional_unpacked_dirs)
            config_obj["additionalUnpackedBlobDirs"] = extras
        stage_bytes(
            staging,
            (spec.plan_uuid, "backupconfig.json"),
            encode_backup_config(config_obj),
        )

        if keyset is not None:
            assert spec.password is not None
            encrypted_keyset = keyset.to_encrypted_bytes(spec.password)
            stage_bytes(staging, (spec.plan_uuid, "encryptedkeyset.dat"), encrypted_keyset)
            if spec.include_keyset_history:
                stage_bytes(
                    staging,
                    (spec.plan_uuid, "keyset_history", "00001", "encryptedkeyset.dat"),
                    encrypted_keyset,
                )

        writer = _SyntheticWriter(staging, spec, keyset)
        extra_ns = frozenset(spec.additional_unpacked_dirs)
        record_paths: dict[str, tuple[Path, ...]] = {}
        try:
            for folder in spec.folders:
                folder_obj: JsonObject = {
                    "localPath": folder.local_path,
                    "name": folder.name,
                }
                if folder.storage_class is not None:
                    folder_obj["storageClass"] = folder.storage_class
                stage_bytes(
                    staging,
                    (spec.plan_uuid, "backupfolders", folder.folder_uuid, "backupfolder.json"),
                    encode_backup_folder(folder_obj, keyset),
                )

                folder_records: list[Path] = []
                for snap in folder.snapshots:
                    tree_loc, total_size, total_files = writer.build_dir_tree(snap.root)
                    root_acl_loc = (
                        writer.write_blob(snap.root_acl, "blobpack", 2)
                        if snap.root_acl is not None
                        else None
                    )
                    root_xattr_locs = tuple(
                        writer.write_blob(xattr, "blobpack", 2) for xattr in snap.root_xattrs
                    )

                    subdir = f"{snap.creation_date // 100000:05d}"
                    filename = f"{snap.creation_date:010d}.backuprecord"
                    parts = (
                        spec.plan_uuid,
                        "backupfolders",
                        folder.folder_uuid,
                        "backuprecords",
                        subdir,
                        filename,
                    )
                    rel_record_path = "/" + "/".join(parts)

                    root_node_json: JsonObject = {
                        "isTree": True,
                        "treeBlobLoc": _blob_loc_to_json(tree_loc),
                        "computerOSType": 1,
                        "dataBlobLocs": [],
                        "xattrsBlobLocs": [_blob_loc_to_json(loc) for loc in root_xattr_locs],
                        "itemSize": total_size,
                        "containedFilesCount": total_files,
                        "modificationTime_sec": snap.creation_date,
                        "modificationTime_nsec": 0,
                        "changeTime_sec": snap.creation_date,
                        "changeTime_nsec": 0,
                        "creationTime_sec": snap.creation_date,
                        "creationTime_nsec": 0,
                        "userName": "mac",
                        "groupName": "staff",
                        "deleted": False,
                        "mac_st_mode": 0o040755,
                        "mac_st_nlink": 2,
                    }
                    if root_acl_loc is not None:
                        root_node_json["aclBlobLoc"] = _blob_loc_to_json(root_acl_loc)
                    if spec.tree_version == 4:
                        # Real v101 records carry the v4 node fields on the root node too.
                        root_node_json.update(
                            {
                                "addedTime_sec": 0,
                                "addedTime_nsec": 0,
                                "documentID": 0,
                                "hasDocumentID": False,
                                "isSparse": False,
                                "sparseLogicalSize": 0,
                                "holes": [],
                                "reparseTag": 0,
                                "reparsePointIsDirectory": False,
                            }
                        )

                    record_obj: JsonObject = {
                        "version": snap.record_version,
                        "localPath": folder.local_path,
                        "backupFolderUUID": folder.folder_uuid,
                        "backupPlanUUID": spec.plan_uuid,
                        "creationDate": snap.creation_date,
                        "isComplete": snap.is_complete,
                        "nodeTreeVersion": spec.tree_version,
                        "relativePath": rel_record_path,
                        "node": root_node_json,
                    }
                    if snap.errors:
                        errors_json: list[JsonValue] = list(snap.errors)
                        record_obj["backupRecordErrors"] = errors_json
                        record_obj["errorCount"] = len(snap.errors)

                    encoded_record = encode_backup_record(
                        record_obj, keyset, extra_namespaces=extra_ns
                    )
                    stage_bytes(staging, parts, encoded_record)
                    folder_records.append(root.joinpath(*parts))

                record_paths[folder.folder_uuid] = tuple(folder_records)

            writer.finalize()
        finally:
            writer.abort()

        for orphan_rel, orphan_bytes in spec.orphan_files:
            rel_parts = tuple(orphan_rel.split("/"))
            if not rel_parts or any(not p for p in rel_parts):
                raise ArqSafetyError("Invalid orphan file path")
            for p in rel_parts:
                validate_component(p)
            stage_bytes(staging, (spec.plan_uuid, *rel_parts), orphan_bytes)

        publish_staging_dir(staging, root)
        published = True
    finally:
        if not published:
            cleanup_staging_dir(staging)

    return BuiltSyntheticBackup(
        root=root,
        plan_uuid=spec.plan_uuid,
        password=spec.password if spec.is_encrypted else None,
        is_encrypted=spec.is_encrypted,
        tree_version=spec.tree_version,
        blob_identifier_type=spec.blob_identifier_type,
        folder_uuids={folder.name: folder.folder_uuid for folder in spec.folders},
        folders=spec.folders,
        record_paths=record_paths,
    )


def _realistic_snapshot_root(
    *,
    year: Literal[2022, 2024, 2026],
    tree_version: TreeVersion,
) -> SyntheticDirSpec:
    sample_xattr = encode_xattr_set((("user.arq_purge_test", b"preserved-xattr"),))
    sample_acl = b"!#acl 1\nuser:FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000:mac:501:allow:read\n"
    shared_payload = b"SHARED-BLOB-BETWEEN-KEPT-AND-PURGED-0123456789" * 64

    sparse_ext = (
        NodeV4Ext(
            added_time_sec=SNAPSHOT_2022_TS,
            added_time_nsec=123456,
            document_id=4242,
            has_document_id=True,
            is_sparse=True,
            sparse_logical_size=32768,
            holes=(SparseHole(4096, 8192), SparseHole(16384, 4096)),
        )
        if tree_version == 4
        else None
    )

    doc_children: list[tuple[str, SyntheticFileSpec | SyntheticDirSpec]] = [
        # Decoy: a personal file whose name looks like a worktree; "wt-*/" must spare it.
        (
            "wt-2023-taxes.pdf",
            SyntheticFileSpec(data=b"%PDF-1.7\nwt decoy personal file\n%%EOF\n"),
        ),
    ]
    if year in (2022, 2024):
        doc_children.append(
            (
                "tax-2022.pdf",
                SyntheticFileSpec(
                    data=b"%PDF-1.7\n2022 Tax Return - Important Historical Record\n%%EOF\n",
                    storage="blobpack",
                    xattrs=(sample_xattr,),
                    acl=sample_acl,
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            )
        )
    doc_children.extend(
        [
            (
                "empty.txt",
                SyntheticFileSpec(
                    data=b"",
                    storage="blobpack",
                    compression=2,
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
            (
                "shared-reference.bin",
                SyntheticFileSpec(
                    data=shared_payload,
                    storage="blobpack",
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
            (
                "obsolete-note.txt",
                SyntheticFileSpec(
                    data=b"deleted-tombstone-content",
                    storage="blobpack",
                    deleted=True,
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
        ]
    )

    # Identical across all 3 snapshots to exercise cross-snapshot subtree deduplication.
    pictures_dir = SyntheticDirSpec(
        children=(
            (
                "family.jpg",
                SyntheticFileSpec(
                    data=b"\xff\xd8\xff\xe0" + bytes(range(256)) * 32 + b"\xff\xd9",
                    storage="largeblobpack" if tree_version >= 2 else "blobpack",
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
            (
                "sparsebundles",
                SyntheticDirSpec(
                    children=(
                        (
                            "Target.sparsebundle",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "bands",
                                        SyntheticDirSpec(
                                            children=(
                                                (
                                                    "0",
                                                    SyntheticFileSpec(
                                                        data=(
                                                            b"BAND0-CHUNK0-" * 256,
                                                            b"BAND0-CHUNK1-" * 256,
                                                            b"BAND0-CHUNK2-" * 256,
                                                        ),
                                                        storage="standardobjects",
                                                        mtime_sec=SNAPSHOT_2022_TS,
                                                        v4_ext=sparse_ext,
                                                    ),
                                                ),
                                            ),
                                            mtime_sec=SNAPSHOT_2022_TS,
                                        ),
                                    ),
                                ),
                                mtime_sec=SNAPSHOT_2022_TS,
                            ),
                        ),
                    ),
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
        ),
        mtime_sec=SNAPSHOT_2022_TS,
    )

    main_py_content = f'"""My repo main ({year})."""\nprint("hello from {year}")\n'.encode()
    myrepo_dir = SyntheticDirSpec(
        children=(
            (
                "main.py",
                SyntheticFileSpec(
                    data=main_py_content,
                    storage="blobpack",
                    mtime_sec=SNAPSHOT_2026_TS if year == 2026 else SNAPSHOT_2024_TS,
                ),
            ),
            (
                "README.md",
                SyntheticFileSpec(
                    data=b"# My Repo\n\nKept sibling documentation.\n",
                    storage="blobpack",
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
            (
                "out",
                SyntheticDirSpec(
                    children=(
                        (
                            "build.o",
                            SyntheticFileSpec(
                                data=f"OBJ-{year}-".encode() * 512,
                                storage="largeblobpack" if tree_version >= 2 else "blobpack",
                            ),
                        ),
                        (
                            "stale.o",
                            SyntheticFileSpec(
                                data=b"stale-deleted-obj",
                                storage="blobpack",
                                deleted=True,
                            ),
                        ),
                    )
                ),
            ),
            (
                "wt-1234",
                SyntheticDirSpec(
                    children=(
                        (
                            "tmp.c",
                            SyntheticFileSpec(
                                data=b"int main(void) { return 0; }\n",
                                storage="blobpack",
                            ),
                        ),
                    )
                ),
            ),
            (
                ".venv-local",
                SyntheticDirSpec(
                    children=(
                        (
                            "pkg.py",
                            SyntheticFileSpec(
                                data=b"VALUE = 123\n",
                                storage="blobpack",
                            ),
                        ),
                    )
                ),
            ),
            (
                "node_modules",
                SyntheticDirSpec(
                    children=(
                        (
                            "pkg",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "index.js",
                                        SyntheticFileSpec(
                                            data=b"module.exports = 42;\n",
                                            storage="blobpack",
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
        )
    )

    library_dir = SyntheticDirSpec(
        children=(
            (
                "Application Support",
                SyntheticDirSpec(
                    children=(
                        (
                            "Firefox",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "profiles.ini",
                                        SyntheticFileSpec(
                                            data=b"[Profile0]\nName=default\nPath=Profiles/abc\n",
                                            storage="blobpack",
                                            mtime_sec=SNAPSHOT_2022_TS,
                                        ),
                                    ),
                                ),
                                mtime_sec=SNAPSHOT_2022_TS,
                            ),
                        ),
                    ),
                    mtime_sec=SNAPSHOT_2022_TS,
                ),
            ),
            (
                "Group Containers",
                SyntheticDirSpec(
                    children=(
                        (
                            "HUAQ24HBR6.dev.orbstack",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "data",
                                        SyntheticDirSpec(
                                            children=(
                                                (
                                                    "data.img.raw",
                                                    SyntheticFileSpec(
                                                        data=(
                                                            b"ORBSTACK-IMG-0-" * 256,
                                                            b"ORBSTACK-IMG-1-" * 256,
                                                        ),
                                                        storage="standardobjects",
                                                    ),
                                                ),
                                            )
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            (
                "pnpm",
                SyntheticDirSpec(
                    children=(
                        (
                            "store",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "blob",
                                        SyntheticFileSpec(
                                            data=b"PNPM-STORE-BLOB-" * 256,
                                            storage="largeblobpack"
                                            if tree_version >= 2
                                            else "blobpack",
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            (
                "Daemon Containers",
                SyntheticDirSpec(
                    children=(
                        (
                            "milo.db",
                            SyntheticFileSpec(
                                data=b"SQLite format 3\x00milo-daemon-data",
                                storage="blobpack",
                            ),
                        ),
                    )
                ),
            ),
        )
    )

    mac_dir = SyntheticDirSpec(
        children=(
            (
                "Documents",
                SyntheticDirSpec(
                    children=tuple(doc_children),
                    xattrs=(sample_xattr,),
                    acl=sample_acl,
                ),
            ),
            ("Pictures", pictures_dir),
            ("Library", library_dir),
            (
                ".claude",
                SyntheticDirSpec(
                    children=(
                        (
                            "projects",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "chat.jsonl",
                                        SyntheticFileSpec(
                                            data=(
                                                f'{{"year":{year},"msg":"session log"}}\n'.encode()
                                            ),
                                            storage="blobpack",
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            (
                ".cache",
                SyntheticDirSpec(
                    children=(
                        (
                            "lm-studio",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "model.bin",
                                        SyntheticFileSpec(
                                            data=(
                                                b"GGUF-WEIGHTS-0-" * 256,
                                                b"GGUF-WEIGHTS-1-" * 256,
                                            ),
                                            storage="standardobjects",
                                        ),
                                    ),
                                    (
                                        "shared-copy.bin",
                                        SyntheticFileSpec(
                                            data=shared_payload,
                                            storage="blobpack",
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            ("src", SyntheticDirSpec(children=(("myrepo", myrepo_dir),))),
        )
    )

    return SyntheticDirSpec(
        children=(
            (
                "Applications",
                SyntheticDirSpec(
                    children=(
                        (
                            "Xcode-15.app",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "bin",
                                        SyntheticFileSpec(
                                            data=b"\xcf\xfa\xed\xfe" + b"XCODE-BIN-" * 512,
                                            storage="largeblobpack"
                                            if tree_version >= 2
                                            else "blobpack",
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            (
                "opt",
                SyntheticDirSpec(
                    children=(
                        (
                            "homebrew",
                            SyntheticDirSpec(
                                children=(
                                    (
                                        "Cellar",
                                        SyntheticDirSpec(
                                            children=(
                                                (
                                                    "tool",
                                                    SyntheticDirSpec(
                                                        children=(
                                                            (
                                                                "bin",
                                                                SyntheticFileSpec(
                                                                    data=b"HOMEBREW-TOOL-BIN-" * 64,
                                                                    storage="blobpack",
                                                                ),
                                                            ),
                                                        )
                                                    ),
                                                ),
                                            )
                                        ),
                                    ),
                                )
                            ),
                        ),
                    )
                ),
            ),
            ("Users", SyntheticDirSpec(children=(("mac", mac_dir),))),
        )
    )


def build_realistic_bloat_dataset(
    root: Path,
    *,
    password: str | None = "test-arq-pass",  # noqa: S107
    tree_version: TreeVersion = 3,
    blob_identifier_type: BlobIdType = 2,
) -> BuiltSyntheticBackup:
    """Create a realistic multi-snapshot synthetic Arq 7 dataset with personal files and bloat."""
    root_xattr = encode_xattr_set((("user.root_tag", b"root-xattr"),))
    root_acl = b"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:read\n"

    record_errors: tuple[JsonObject, ...] = (
        {
            "localPath": "/Users/mac/Documents/unreadable.pdf",
            "errorMessage": "Permission denied",
        },
        {
            "localPath": "/Users/mac/.cache/lm-studio/model.bin",
            "errorMessage": "Resource busy",
        },
        {
            "relativePath": "Users/mac/src/myrepo/node_modules/pkg/deep/sub.js",
            "errorMessage": "Permission denied",
        },
    )

    main_folder = SyntheticFolderSpec(
        folder_uuid=MAIN_FOLDER_UUID,
        local_path="/",
        name="Macintosh HD",
        snapshots=(
            SyntheticSnapshotSpec(
                creation_date=SNAPSHOT_2022_TS,
                root=_realistic_snapshot_root(year=2022, tree_version=tree_version),
                errors=record_errors,
                root_acl=root_acl,
                root_xattrs=(root_xattr,),
            ),
            SyntheticSnapshotSpec(
                creation_date=SNAPSHOT_2024_TS,
                root=_realistic_snapshot_root(year=2024, tree_version=tree_version),
                errors=record_errors,
                root_acl=root_acl,
                root_xattrs=(root_xattr,),
            ),
            SyntheticSnapshotSpec(
                creation_date=SNAPSHOT_2026_TS,
                root=_realistic_snapshot_root(year=2026, tree_version=tree_version),
                errors=record_errors,
                root_acl=root_acl,
                root_xattrs=(root_xattr,),
            ),
        ),
    )

    stray_dmg_folder = SyntheticFolderSpec(
        folder_uuid=STRAY_DMG_FOLDER_UUID,
        local_path="/Volumes/Installer.dmg",
        name="Installer.dmg",
        snapshots=(
            SyntheticSnapshotSpec(
                creation_date=SNAPSHOT_2024_TS,
                root=SyntheticDirSpec(
                    children=(
                        (
                            "Install.pkg",
                            SyntheticFileSpec(
                                data=b"DMG-INSTALLER-PAYLOAD-" * 256,
                                storage="blobpack",
                            ),
                        ),
                    )
                ),
            ),
        ),
    )

    spec = SyntheticBackupSpec(
        folders=(main_folder, stray_dmg_folder),
        plan_uuid=DEFAULT_PLAN_UUID,
        backup_name="Synthetic Bloat Test",
        computer_name="synthetic-mac",
        is_encrypted=password is not None,
        password=password,
        tree_version=tree_version,
        blob_identifier_type=blob_identifier_type,
        include_keyset_history=True,
        orphan_files=(
            ("standardobjects/ff/deadbeef0000orphan", b"orphan-unpacked-bytes"),
            ("blobpacks/ff/deadbeef0000orphan.pack", b"orphan-pack-bytes"),
        ),
    )
    return build_synthetic_backup(root, spec)
