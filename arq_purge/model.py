"""Wire-width domain objects. Tree order and optional string presence are significant."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, TypeAlias

TreeVersion: TypeAlias = Literal[1, 2, 3, 4]
CompressionType: TypeAlias = Literal[0, 1, 2]
BlobIdType: TypeAlias = Literal[1, 2]
PathParts: TypeAlias = tuple[str, ...]
JsonScalar: TypeAlias = bool | int | float | str | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]


@dataclass(frozen=True, slots=True)
class BlobLoc:
    blob_identifier: str
    is_packed: bool
    is_large_pack: bool
    relative_path: str | None
    offset: int
    length: int
    stretch_encryption_key: bool
    compression_type: CompressionType


@dataclass(frozen=True, slots=True)
class SparseHole:
    first: int
    second: int


@dataclass(frozen=True, slots=True)
class NodeV4Ext:
    added_time_sec: int = 0
    added_time_nsec: int = 0
    document_id: int = 0
    has_document_id: bool = False
    is_sparse: bool = False
    sparse_logical_size: int = 0
    holes: tuple[SparseHole, ...] = ()


@dataclass(frozen=True, slots=True)
class Node:
    is_tree: bool = False
    tree_blob_loc: BlobLoc | None = None
    computer_os_type: int = 0
    data_blob_locs: tuple[BlobLoc, ...] = ()
    acl_blob_loc: BlobLoc | None = None
    xattrs_blob_locs: tuple[BlobLoc, ...] = ()
    item_size: int = 0
    contained_files_count: int = 0
    modification_time_sec: int = 0
    modification_time_nsec: int = 0
    change_time_sec: int = 0
    change_time_nsec: int = 0
    creation_time_sec: int = 0
    creation_time_nsec: int = 0
    user_name: str | None = None
    group_name: str | None = None
    deleted: bool = False
    mac_st_dev: int = 0
    mac_st_ino: int = 0
    mac_st_mode: int = 0
    mac_st_nlink: int = 0
    mac_st_uid: int = 0
    mac_st_gid: int = 0
    mac_st_rdev: int = 0
    mac_st_flags: int = 0
    win_attrs: int = 0
    reparse_tag: int = 0
    reparse_point_is_directory: bool = False
    v4_ext: NodeV4Ext | None = None


@dataclass(frozen=True, slots=True)
class Tree:
    version: TreeVersion
    children: tuple[tuple[str, Node], ...]


@dataclass(frozen=True, slots=True)
class BackupConfig:
    backup_name: str
    computer_name: str
    is_encrypted: bool
    blob_identifier_type: BlobIdType


@dataclass(frozen=True, slots=True)
class BackupFolderMeta:
    local_path: str
    name: str
    storage_class: str | int | None


@dataclass(frozen=True, slots=True)
class BackupRecordDoc:
    version: Literal[100, 101]
    local_path: str
    backup_folder_uuid: str
    backup_plan_uuid: str
    creation_date: int | float
    is_complete: bool
    node: Node
    node_tree_version: int | None
    relative_path: str | None
    original: JsonObject = field(repr=False, hash=False)


@dataclass(frozen=True, slots=True)
class TreeResult:
    location: BlobLoc
    item_size: int
    contained_files_count: int
