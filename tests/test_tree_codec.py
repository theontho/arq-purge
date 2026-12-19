"""Differential tests of the tree codec against the previous pure-Python implementation.

The `_legacy_*` codec below is a verbatim copy of the field-by-field reader and writer that
`arq_purge.format` used before the struct-based rewrite. It is kept here temporarily as the
reference for byte-identical round trips and for which malformed inputs must be rejected.

Run `uv run python tests/test_tree_codec.py` for the microbenchmark.
"""

from __future__ import annotations

import random
import sys
from collections.abc import Callable
from copy import copy
from dataclasses import fields, replace
from functools import partial
from struct import pack
from time import perf_counter
from typing import TYPE_CHECKING, ClassVar, Self, SupportsIndex, TypeVar, cast

import pytest

from arq_purge.errors import ArqFormatError
from arq_purge.format import decode_tree, encode_tree
from arq_purge.model import (
    BlobLoc,
    CompressionType,
    Node,
    NodeV4Ext,
    SparseHole,
    Tree,
    TreeVersion,
)

if TYPE_CHECKING:
    from _typeshed import ReadableBuffer

PLAN = "24FE25CA-063E-41A2-816A-B190CF570421"

# --- Legacy reference codec (verbatim behaviour of the previous implementation) ---------------

_LEGACY_MAX_BLOB_SIZE = 512 * 1024 * 1024
_LEGACY_MAX_COUNT = 1_000_000
_LEGACY_MAX_LOCATION = 1_000_000_000


def _legacy_check_size(size: int, maximum: int) -> None:
    if size > min(maximum, _LEGACY_MAX_BLOB_SIZE):
        raise ArqFormatError("Uncompressed size exceeds limit")


def _legacy_require_str(value: object, name: str = "value") -> str:
    if not isinstance(value, str):
        raise ArqFormatError(f"Expected string: {name}")
    return value


def _legacy_require_bool(value: object, name: str = "value") -> bool:
    if type(value) is not bool:
        raise ArqFormatError(f"Expected boolean: {name}")
    return value


def _legacy_require_int(value: object, name: str = "value") -> int:
    if type(value) is not int:
        raise ArqFormatError(f"Expected integer: {name}")
    return value


def _legacy_compression(value: int) -> CompressionType:
    if type(value) is not int or value not in (0, 1, 2):
        raise ArqFormatError("Unsupported compression type")
    return cast(CompressionType, value)


class _LegacyBinaryReader:
    def __init__(self, raw: bytes) -> None:
        _legacy_check_size(len(raw), _LEGACY_MAX_BLOB_SIZE)
        self._raw = raw
        self._pos = 0

    @property
    def remaining(self) -> int:
        return len(self._raw) - self._pos

    def read(self, length: int) -> bytes:
        if not 0 <= length <= self.remaining:
            raise ArqFormatError("Truncated binary data")
        start = self._pos
        self._pos += length
        return self._raw[start : self._pos]

    def boolean(self) -> bool:
        value = self.read(1)[0]
        if value > 1:
            raise ArqFormatError("Invalid boolean")
        return bool(value)

    def u32(self) -> int:
        return int.from_bytes(self.read(4), "big")

    def i32(self) -> int:
        return int.from_bytes(self.read(4), "big", signed=True)

    def u64(self) -> int:
        return int.from_bytes(self.read(8), "big")

    def i64(self) -> int:
        return int.from_bytes(self.read(8), "big", signed=True)

    def count(self) -> int:
        size = self.u64()
        if size > min(_LEGACY_MAX_COUNT, self.remaining):
            raise ArqFormatError("Invalid array count")
        return size

    def data(self) -> bytes:
        return self.read(self.u64())

    def string(self) -> str | None:
        if not self.boolean():
            return None
        try:
            return self.data().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ArqFormatError("Invalid UTF-8 string") from exc

    def require_eof(self) -> None:
        if self.remaining:
            raise ArqFormatError("Unexpected trailing bytes")


class _LegacyBinaryWriter:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def _append(self, data: bytes) -> None:
        _legacy_check_size(len(self._buffer) + len(data), _LEGACY_MAX_BLOB_SIZE)
        self._buffer.extend(data)

    def boolean(self, value: bool) -> None:
        self._append(b"\x01" if _legacy_require_bool(value) else b"\x00")

    def _integer(self, value: int, size: int, signed: bool) -> None:
        try:
            self._append(_legacy_require_int(value).to_bytes(size, "big", signed=signed))
        except OverflowError as exc:
            raise ArqFormatError("Integer outside wire range") from exc

    def u32(self, value: int) -> None:
        self._integer(value, 4, False)

    def i32(self, value: int) -> None:
        self._integer(value, 4, True)

    def u64(self, value: int) -> None:
        self._integer(value, 8, False)

    def i64(self, value: int) -> None:
        self._integer(value, 8, True)

    def count(self, value: int) -> None:
        if value > _LEGACY_MAX_COUNT:
            raise ArqFormatError("Array too large")
        self.u64(value)

    def data(self, value: bytes) -> None:
        self.u64(len(value))
        self._append(value)

    def string(self, value: str | None) -> None:
        self.boolean(value is not None)
        if value is not None:
            try:
                self.data(value.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise ArqFormatError("Invalid Unicode string") from exc

    def finish(self) -> bytes:
        return bytes(self._buffer)


def _legacy_tree_version(version: int) -> TreeVersion:
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise ArqFormatError("Unsupported tree version")
    return cast(TreeVersion, version)


def _legacy_location_size(value: int) -> int:
    if not 0 <= value <= _LEGACY_MAX_LOCATION:
        raise ArqFormatError("Blob offset or length exceeds Arq reader bounds")
    return value


def _legacy_read_location(r: _LegacyBinaryReader, version: TreeVersion) -> BlobLoc:
    return BlobLoc(
        blob_identifier=_legacy_require_str(r.string(), "blobIdentifier"),
        is_packed=r.boolean(),
        is_large_pack=r.boolean() if version >= 2 else False,
        relative_path=r.string(),
        offset=_legacy_location_size(r.u64()),
        length=_legacy_location_size(r.u64()),
        stretch_encryption_key=r.boolean(),
        compression_type=_legacy_compression(r.u32()),
    )


def _legacy_write_location(w: _LegacyBinaryWriter, version: TreeVersion, loc: BlobLoc) -> None:
    w.string(_legacy_require_str(loc.blob_identifier))
    w.boolean(loc.is_packed)
    if version >= 2:
        w.boolean(loc.is_large_pack)
    elif loc.is_large_pack:
        raise ArqFormatError("Tree v1 cannot represent large packs")
    w.string(loc.relative_path)
    w.u64(_legacy_location_size(loc.offset))
    w.u64(_legacy_location_size(loc.length))
    w.boolean(loc.stretch_encryption_key)
    w.u32(_legacy_compression(loc.compression_type))


def _legacy_read_v4(r: _LegacyBinaryReader) -> NodeV4Ext:
    return NodeV4Ext(
        added_time_sec=r.i64(),
        added_time_nsec=r.i64(),
        document_id=r.u32(),
        has_document_id=r.boolean(),
        is_sparse=r.boolean(),
        sparse_logical_size=r.u64(),
        holes=tuple(SparseHole(r.u64(), r.u64()) for _ in range(r.count())),
    )


def _legacy_read_node(r: _LegacyBinaryReader, version: TreeVersion) -> Node:
    is_tree = r.boolean()
    return Node(
        is_tree=is_tree,
        tree_blob_loc=_legacy_read_location(r, version) if is_tree else None,
        computer_os_type=r.u32(),
        data_blob_locs=tuple(_legacy_read_location(r, version) for _ in range(r.count())),
        acl_blob_loc=_legacy_read_location(r, version) if r.boolean() else None,
        xattrs_blob_locs=tuple(_legacy_read_location(r, version) for _ in range(r.count())),
        item_size=r.u64(),
        contained_files_count=r.u64(),
        modification_time_sec=r.i64(),
        modification_time_nsec=r.i64(),
        change_time_sec=r.i64(),
        change_time_nsec=r.i64(),
        creation_time_sec=r.i64(),
        creation_time_nsec=r.i64(),
        user_name=r.string(),
        group_name=r.string(),
        deleted=r.boolean(),
        mac_st_dev=r.i32(),
        mac_st_ino=r.u64(),
        mac_st_mode=r.u32(),
        mac_st_nlink=r.u32(),
        mac_st_uid=r.u32(),
        mac_st_gid=r.u32(),
        mac_st_rdev=r.i32(),
        mac_st_flags=r.u32(),
        win_attrs=r.u32(),
        reparse_tag=r.u32() if version >= 2 else 0,
        reparse_point_is_directory=r.boolean() if version >= 2 else False,
        v4_ext=_legacy_read_v4(r) if version == 4 else None,
    )


def _legacy_write_node(w: _LegacyBinaryWriter, version: TreeVersion, node: Node) -> None:
    if node.is_tree != (node.tree_blob_loc is not None):
        raise ArqFormatError("Inconsistent tree location")
    w.boolean(node.is_tree)
    if node.tree_blob_loc is not None:
        _legacy_write_location(w, version, node.tree_blob_loc)
    w.u32(node.computer_os_type)
    w.count(len(node.data_blob_locs))
    for loc in node.data_blob_locs:
        _legacy_write_location(w, version, loc)
    w.boolean(node.acl_blob_loc is not None)
    if node.acl_blob_loc is not None:
        _legacy_write_location(w, version, node.acl_blob_loc)
    w.count(len(node.xattrs_blob_locs))
    for loc in node.xattrs_blob_locs:
        _legacy_write_location(w, version, loc)
    w.u64(node.item_size)
    w.u64(node.contained_files_count)
    w.i64(node.modification_time_sec)
    w.i64(node.modification_time_nsec)
    w.i64(node.change_time_sec)
    w.i64(node.change_time_nsec)
    w.i64(node.creation_time_sec)
    w.i64(node.creation_time_nsec)
    w.string(node.user_name)
    w.string(node.group_name)
    w.boolean(node.deleted)
    w.i32(node.mac_st_dev)
    w.u64(node.mac_st_ino)
    w.u32(node.mac_st_mode)
    w.u32(node.mac_st_nlink)
    w.u32(node.mac_st_uid)
    w.u32(node.mac_st_gid)
    w.i32(node.mac_st_rdev)
    w.u32(node.mac_st_flags)
    w.u32(node.win_attrs)
    if version >= 2:
        w.u32(node.reparse_tag)
        w.boolean(node.reparse_point_is_directory)
    elif node.reparse_tag or node.reparse_point_is_directory:
        raise ArqFormatError("Tree v1 cannot represent reparse fields")
    ext = node.v4_ext
    if (version == 4) != (ext is not None):
        raise ArqFormatError("Incompatible v4 extension")
    if ext is not None:
        w.i64(ext.added_time_sec)
        w.i64(ext.added_time_nsec)
        w.u32(ext.document_id)
        w.boolean(ext.has_document_id)
        w.boolean(ext.is_sparse)
        w.u64(ext.sparse_logical_size)
        w.count(len(ext.holes))
        for hole in ext.holes:
            w.u64(hole.first)
            w.u64(hole.second)


def _legacy_child_name(name: str | None, seen: set[str]) -> str:
    if not name or name in (".", "..") or "/" in name or "\x00" in name or name in seen:
        raise ArqFormatError("Invalid or duplicate child name")
    seen.add(name)
    return name


def legacy_decode_tree(raw: bytes) -> Tree:
    reader = _LegacyBinaryReader(raw)
    version = _legacy_tree_version(reader.u32())
    seen: set[str] = set()
    children = tuple(
        (_legacy_child_name(reader.string(), seen), _legacy_read_node(reader, version))
        for _ in range(reader.count())
    )
    reader.require_eof()
    return Tree(version, children)


def legacy_encode_tree(tree: Tree) -> bytes:
    writer = _LegacyBinaryWriter()
    version = _legacy_tree_version(tree.version)
    writer.u32(version)
    writer.count(len(tree.children))
    seen: set[str] = set()
    for name, node in tree.children:
        writer.string(_legacy_child_name(name, seen))
        _legacy_write_node(writer, version, node)
    return writer.finish()


# --- Synthetic trees of realistic shape -------------------------------------------------------


def _random_location(rng: random.Random, version: TreeVersion) -> BlobLoc:
    blob_id = f"{rng.getrandbits(160):040x}"
    packed = rng.random() < 0.9
    return BlobLoc(
        blob_identifier=blob_id,
        is_packed=packed,
        is_large_pack=version >= 2 and packed and rng.random() < 0.1,
        relative_path=(
            f"/{PLAN}/blobpacks/{blob_id[:2]}/{blob_id}.pack"
            if packed
            else (None if rng.random() < 0.5 else f"/{PLAN}/standardobjects/{blob_id}")
        ),
        offset=rng.randrange(0, 1_000_000_000),
        length=rng.randrange(0, 1 << 24),
        stretch_encryption_key=rng.random() < 0.9,
        compression_type=rng.choice((0, 1, 2)),
    )


def _random_v4_ext(rng: random.Random) -> NodeV4Ext:
    sparse = rng.random() < 0.1
    return NodeV4Ext(
        added_time_sec=rng.randrange(-(1 << 63), 1 << 63),
        added_time_nsec=rng.randrange(0, 1_000_000_000),
        document_id=rng.randrange(0, 1 << 32),
        has_document_id=rng.random() < 0.3,
        is_sparse=sparse,
        sparse_logical_size=rng.randrange(0, 1 << 64) if sparse else 0,
        holes=tuple(
            SparseHole(rng.randrange(0, 1 << 64), rng.randrange(0, 1 << 64))
            for _ in range(rng.randrange(0, 4) if sparse else 0)
        ),
    )


def _random_node(rng: random.Random, version: TreeVersion) -> Node:
    is_tree = rng.random() < 0.2
    mtime = rng.randrange(1_400_000_000, 1_800_000_000)
    return Node(
        is_tree=is_tree,
        tree_blob_loc=_random_location(rng, version) if is_tree else None,
        computer_os_type=1,
        data_blob_locs=()
        if is_tree
        else tuple(
            _random_location(rng, version) for _ in range(rng.choice((0, 1, 1, 1, 1, 2, 3)))
        ),
        acl_blob_loc=_random_location(rng, version) if rng.random() < 0.05 else None,
        xattrs_blob_locs=tuple(
            _random_location(rng, version) for _ in range(1 if rng.random() < 0.15 else 0)
        ),
        item_size=rng.randrange(0, 1 << 40),
        contained_files_count=rng.randrange(0, 10_000) if is_tree else 0,
        modification_time_sec=mtime,
        modification_time_nsec=rng.randrange(0, 1_000_000_000),
        change_time_sec=mtime,
        change_time_nsec=rng.randrange(0, 1_000_000_000),
        creation_time_sec=mtime - rng.randrange(0, 1_000_000),
        creation_time_nsec=rng.randrange(0, 1_000_000_000),
        user_name=rng.choice(("mac", "root", None, "")),
        group_name=rng.choice(("staff", "wheel", None)),
        deleted=rng.random() < 0.05,
        mac_st_dev=rng.randrange(-(1 << 31), 1 << 31),
        mac_st_ino=rng.randrange(0, 1 << 64),
        mac_st_mode=0o040755 if is_tree else 0o100644,
        mac_st_nlink=rng.randrange(1, 1 << 32),
        mac_st_uid=501,
        mac_st_gid=20,
        mac_st_rdev=rng.randrange(-(1 << 31), 1 << 31),
        mac_st_flags=rng.randrange(0, 1 << 32),
        win_attrs=rng.randrange(0, 1 << 32),
        reparse_tag=rng.randrange(0, 1 << 32) if version >= 2 else 0,
        reparse_point_is_directory=version >= 2 and rng.random() < 0.05,
        v4_ext=_random_v4_ext(rng) if version == 4 else None,
    )


_NAME_STEMS = ("IMG_", "notes", "文書", "e\u0301t\u00e9", "report-final", "x")


def random_tree(rng: random.Random, version: TreeVersion, children: int) -> Tree:
    names = [
        f"{rng.choice(_NAME_STEMS)}{index}.{rng.choice(('jpg', 'txt', 'pdf'))}"
        for index in range(children)
    ]
    return Tree(version, tuple((name, _random_node(rng, version)) for name in names))


# --- Differential tests ----------------------------------------------------------------------

VERSIONS: tuple[TreeVersion, ...] = (1, 2, 3, 4)


def _rng(seed: int) -> random.Random:
    return random.Random(seed)  # noqa: S311 - deterministic fuzzing, not cryptography


def feature_tree(version: TreeVersion) -> Tree:
    """Small tree that exercises every optional wire field the version can carry."""
    v2 = version >= 2
    packed = BlobLoc("a" * 40, True, v2, f"/{PLAN}/blobpacks/aa/x.pack", 42, 73, True, 2)
    loose = BlobLoc("b", False, False, None, 0, 1_000_000_000, False, 0)
    empty_path = BlobLoc("", False, False, "", 1, 0, True, 1)
    ext = NodeV4Ext(-9, 10, 123, True, True, 100, (SparseHole(4, 5), SparseHole(8, 9)))
    file_node = Node(
        computer_os_type=1,
        data_blob_locs=(packed, loose),
        acl_blob_loc=empty_path,
        xattrs_blob_locs=(loose, empty_path),
        item_size=2**64 - 1,
        modification_time_sec=-(2**63),
        creation_time_nsec=2**63 - 1,
        user_name=None,
        group_name="",
        mac_st_dev=-(2**31),
        mac_st_ino=2**64 - 1,
        mac_st_mode=0xFFFFFFFF,
        mac_st_rdev=2**31 - 1,
        reparse_tag=7 if v2 else 0,
        v4_ext=ext if version == 4 else None,
    )
    dir_node = Node(
        is_tree=True,
        tree_blob_loc=packed,
        contained_files_count=3,
        user_name="mac",
        group_name="staff",
        deleted=True,
        reparse_point_is_directory=v2,
        v4_ext=NodeV4Ext() if version == 4 else None,
    )
    return Tree(version, (("文é", file_node), ("e\u0301", dir_node)))


def _decoded(decode: Callable[[bytes], Tree], raw: bytes) -> str:
    """Outcome as text: repr also distinguishes bool from int fields."""
    try:
        return repr(decode(raw))
    except ArqFormatError as exc:
        return f"rejected: {type(exc).__name__}"


def _encoded(encode: Callable[[Tree], bytes], tree: Tree) -> bytes | str:
    try:
        return encode(tree)
    except ArqFormatError as exc:
        return f"rejected: {type(exc).__name__}"


def _assert_decodes_like_legacy(raw: bytes) -> None:
    assert _decoded(decode_tree, raw) == _decoded(legacy_decode_tree, raw), raw.hex()


@pytest.mark.parametrize("version", VERSIONS)
def test_round_trip_matches_legacy(version: TreeVersion) -> None:
    rng = _rng(version)
    trees = [feature_tree(version), Tree(version, ())]
    trees += [random_tree(rng, version, rng.randrange(1, 40)) for _ in range(40)]
    for tree in trees:
        raw = encode_tree(tree)
        assert raw == legacy_encode_tree(tree)
        decoded = decode_tree(raw)
        assert decoded == tree
        assert repr(decoded) == repr(legacy_decode_tree(raw))
        assert encode_tree(decoded) == raw


@pytest.mark.parametrize("version", VERSIONS)
def test_malformed_bytes_rejected_like_legacy(version: TreeVersion) -> None:
    raw = encode_tree(feature_tree(version))
    for end in range(len(raw)):
        _assert_decodes_like_legacy(raw[:end])
    _assert_decodes_like_legacy(raw + b"\0")
    for index in range(len(raw)):
        for value in {0, 1, 2, 0x7F, 0xFF, raw[index] ^ 1}:
            _assert_decodes_like_legacy(raw[:index] + bytes([value]) + raw[index + 1 :])
    for index in range(len(raw) - 7):
        for value in (1, 2**30, 2**63, 2**64 - 1):
            _assert_decodes_like_legacy(raw[:index] + pack(">Q", value) + raw[index + 8 :])
    rng = _rng(100 + version)
    for _ in range(2000):
        data = bytearray(raw)
        for _ in range(rng.randrange(1, 4)):
            index = rng.randrange(len(data))
            action = rng.randrange(3)
            if action == 0:
                data[index] = rng.randrange(256)
            elif action == 1:
                del data[index]
            else:
                data.insert(index, rng.randrange(256))
        _assert_decodes_like_legacy(bytes(data))


_INT_PROBES: tuple[object, ...] = (
    -1,
    3,
    2**31 - 1,
    2**31,
    -(2**31) - 1,
    2**32 - 1,
    2**32,
    2**63,
    -(2**63) - 1,
    2**64 - 1,
    2**64,
    1_000_000_001,
    True,
    1.0,
    0.0,
)
_BOOL_PROBES: tuple[object, ...] = (True, False, 0, 1, 2, None)
_STRING_PROBES: tuple[object, ...] = (None, "", "x", "\ud800", "a/b", ".", "\0")


_PROBES_BY_ANNOTATION: dict[object, tuple[object, ...]] = {
    "int": _INT_PROBES,
    "bool": _BOOL_PROBES,
    "str": _STRING_PROBES,
    "str | None": _STRING_PROBES,
    "CompressionType": _INT_PROBES,
}


_Model = TypeVar("_Model", BlobLoc, SparseHole, NodeV4Ext, Node)


def _with_field(obj: _Model, name: str, value: object) -> _Model:
    """Copy with one field forced to a value its annotation may not allow."""
    clone = copy(obj)
    object.__setattr__(clone, name, value)
    return clone


def _field_variants(obj: _Model) -> list[_Model]:
    return [
        _with_field(obj, item.name, probe)
        for item in fields(obj)
        for probe in _PROBES_BY_ANNOTATION.get(item.type, ())
    ]


def _node_variants(node: Node) -> list[Node]:
    variants = _field_variants(node)
    for loc_field in ("tree_blob_loc", "acl_blob_loc"):
        loc = getattr(node, loc_field)
        if isinstance(loc, BlobLoc):
            variants += [_with_field(node, loc_field, bad) for bad in _field_variants(loc)]
    for locs_field in ("data_blob_locs", "xattrs_blob_locs"):
        locs: tuple[BlobLoc, ...] = getattr(node, locs_field)
        if locs:
            variants += [
                _with_field(node, locs_field, (bad, *locs[1:])) for bad in _field_variants(locs[0])
            ]
    ext = node.v4_ext
    if ext is not None:
        variants += [replace(node, v4_ext=bad) for bad in _field_variants(ext)]
        if ext.holes:
            variants += [
                replace(node, v4_ext=replace(ext, holes=(bad, *ext.holes[1:])))
                for bad in _field_variants(ext.holes[0])
            ]
    variants += [replace(node, v4_ext=None), replace(node, v4_ext=NodeV4Ext())]
    variants += [replace(node, is_tree=not node.is_tree)]
    return variants


@pytest.mark.parametrize("version", VERSIONS)
def test_invalid_trees_rejected_like_legacy(version: TreeVersion) -> None:
    tree = feature_tree(version)
    (first_name, first), (second_name, second) = tree.children
    candidates = [
        Tree(version, ((first_name, variant), (second_name, second)))
        for variant in _node_variants(first)
    ]
    candidates += [
        Tree(version, ((first_name, first), (second_name, variant)))
        for variant in _node_variants(second)
    ]
    candidates += [
        Tree(version, ((cast(str, name), first),)) for name in (*_STRING_PROBES, "..", "文é")
    ]
    candidates += [Tree(version, ((first_name, first), (first_name, second)))]
    candidates += [Tree(cast(TreeVersion, bad), tree.children) for bad in (0, 5, True)]
    for other in VERSIONS:
        candidates.append(Tree(other, tree.children))
    outcomes = set()
    for candidate in candidates:
        outcome = _encoded(encode_tree, candidate)
        assert outcome == _encoded(legacy_encode_tree, candidate), candidate
        outcomes.add(isinstance(outcome, bytes))
    assert outcomes == {True, False}


def test_size_limit_matches_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    import arq_purge.format

    tree = feature_tree(4)
    raw = encode_tree(tree)
    for limit in (len(raw) - 1, len(raw)):
        monkeypatch.setattr(arq_purge.format, "MAX_BLOB_SIZE", limit)
        monkeypatch.setattr(sys.modules[__name__], "_LEGACY_MAX_BLOB_SIZE", limit)
        assert _encoded(encode_tree, tree) == _encoded(legacy_encode_tree, tree)
        assert _decoded(decode_tree, raw) == _decoded(legacy_decode_tree, raw)
        assert _decoded(decode_tree, raw).startswith("rejected") == (limit < len(raw))


@pytest.mark.parametrize("version", VERSIONS)
def test_count_limits_match_legacy(version: TreeVersion, monkeypatch: pytest.MonkeyPatch) -> None:
    import arq_purge.format

    file_node, dir_node = (node for _, node in feature_tree(version).children)
    loc = file_node.data_blob_locs[0]
    candidates = [
        Tree(version, (("a", dir_node), ("b", dir_node))),
        Tree(version, (("a", replace(dir_node, data_blob_locs=(loc, loc))),)),
        Tree(version, (("a", replace(dir_node, xattrs_blob_locs=(loc, loc))),)),
    ]
    if version == 4:
        holes = (SparseHole(1, 2), SparseHole(3, 4))
        candidates.append(Tree(version, (("a", replace(dir_node, v4_ext=NodeV4Ext(holes=holes))),)))
    raws = [encode_tree(candidate) for candidate in candidates]
    monkeypatch.setattr(arq_purge.format, "_MAX_COUNT", 1)
    monkeypatch.setattr(sys.modules[__name__], "_LEGACY_MAX_COUNT", 1)
    for candidate, raw in zip(candidates, raws, strict=True):
        assert _encoded(encode_tree, candidate) == _encoded(legacy_encode_tree, candidate)
        assert _encoded(encode_tree, candidate) == "rejected: ArqFormatError"
        _assert_decodes_like_legacy(raw)
        assert _decoded(decode_tree, raw) == "rejected: ArqFormatError"


class _PeakBytearray(bytearray):
    """Encoder output buffer that records the largest size it ever reached."""

    peak: ClassVar[int] = 0

    def _record(self) -> None:
        _PeakBytearray.peak = max(_PeakBytearray.peak, len(self))

    # bytearray narrows MutableSequence.__iadd__ to buffers; mirror bytearray, not the ABC.
    def __iadd__(self, value: ReadableBuffer) -> Self:  # type: ignore[override]
        result = super().__iadd__(value)
        self._record()
        return result

    def append(self, item: SupportsIndex) -> None:
        super().append(item)
        self._record()


def _bounded_encoding_cases() -> list[tuple[str, Tree]]:
    loc = BlobLoc("b", False, False, "x" * 128, 0, 1, False, 0)
    holes = tuple(SparseHole(index, 1) for index in range(1000))
    return [
        ("data locations", Tree(2, (("x", Node(data_blob_locs=(loc,) * 1000)),))),
        ("xattr locations", Tree(2, (("x", Node(xattrs_blob_locs=(loc,) * 1000)),))),
        ("sparse holes", Tree(4, (("x", Node(v4_ext=NodeV4Ext(holes=holes))),))),
        ("children", Tree(2, tuple((f"child{index}", Node()) for index in range(1000)))),
        ("long name", Tree(2, (("x" * 100_000, Node()),))),
    ]


@pytest.mark.parametrize(
    "tree",
    [tree for _, tree in _bounded_encoding_cases()],
    ids=[label for label, _ in _bounded_encoding_cases()],
)
def test_encoding_stops_at_size_limit(tree: Tree, monkeypatch: pytest.MonkeyPatch) -> None:
    """A tree far over MAX_BLOB_SIZE is rejected before its buffer grows past the limit.

    Only fixed-width fields are written without a prior size check. The longest run of them
    between two checks (a location tail, a node's flags and counts, its sizes and times) is
    under 128 bytes, however many locations, holes or children follow.
    """
    import arq_purge.format

    limit = 256
    monkeypatch.setattr(arq_purge.format, "MAX_BLOB_SIZE", limit)
    monkeypatch.setattr(sys.modules[__name__], "_LEGACY_MAX_BLOB_SIZE", limit)
    monkeypatch.setattr(arq_purge.format, "bytearray", _PeakBytearray, raising=False)
    monkeypatch.setattr(_PeakBytearray, "peak", 0)
    with pytest.raises(ArqFormatError, match="size exceeds limit"):
        encode_tree(tree)
    assert _PeakBytearray.peak < limit + 128
    assert _encoded(legacy_encode_tree, tree) == "rejected: ArqFormatError"


def test_reviewer_size_reproducer_stays_within_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """1,000 locations with 128-character paths against a 256-byte limit."""
    import arq_purge.format

    loc = BlobLoc("b", False, False, "x" * 128, 0, 1, False, 0)
    tree = Tree(2, (("x", Node(data_blob_locs=(loc,) * 1000)),))
    monkeypatch.setattr(arq_purge.format, "MAX_BLOB_SIZE", 256)
    monkeypatch.setattr(arq_purge.format, "bytearray", _PeakBytearray, raising=False)
    monkeypatch.setattr(_PeakBytearray, "peak", 0)
    with pytest.raises(ArqFormatError):
        encode_tree(tree)
    assert _PeakBytearray.peak <= 256


def _malformed_model_trees() -> list[Tree]:
    """Values of the wrong shape that the previous codec rejected with TypeError or
    AttributeError instead of ArqFormatError."""
    loc = BlobLoc("b", False, False, None, 0, 1, False, 0)
    v4_node = Node(v4_ext=NodeV4Ext())
    trees: list[Tree] = []
    for value in (None, 5, "x", object()):
        not_none = () if value is None else (value,)
        not_str = () if isinstance(value, str) else not_none
        for array in ("data_blob_locs", "xattrs_blob_locs"):
            trees.append(Tree(4, (("x", _with_field(v4_node, array, value)),)))
        trees.append(Tree(4, (("x", Node(v4_ext=_with_field(NodeV4Ext(), "holes", value))),)))
        trees.append(Tree(4, (("x", Node(v4_ext=NodeV4Ext(holes=(cast(SparseHole, value),)))),)))
        trees.append(Tree(2, (("x", Node(data_blob_locs=(cast(BlobLoc, value),))),)))
        trees.append(Tree(2, (("x", cast(Node, value)),)))
        trees.append(Tree(2, (cast(tuple[str, Node], value),)))
        trees.append(Tree(2, cast(tuple[tuple[str, Node], ...], value)))
        for bad in not_none:
            trees.append(Tree(4, (("x", _with_field(Node(), "v4_ext", bad)),)))
            trees.append(Tree(2, (("x", Node(acl_blob_loc=cast(BlobLoc, bad))),)))
            trees.append(Tree(2, (("x", _with_field(Node(is_tree=True), "tree_blob_loc", bad)),)))
        for bad in not_str:
            for string in ("user_name", "group_name"):
                trees.append(Tree(2, (("x", _with_field(Node(), string, bad)),)))
            trees.append(Tree(2, ((cast(str, bad), Node()),)))
            relative_path = _with_field(loc, "relative_path", bad)
            trees.append(Tree(2, (("x", Node(data_blob_locs=(relative_path,))),)))
    trees.append(Tree(2, (("x", _with_field(Node(computer_os_type=-1), "data_blob_locs", None)),)))
    return trees


@pytest.mark.parametrize("tree", _malformed_model_trees())
def test_malformed_model_values_raise_format_error(tree: Tree) -> None:
    with pytest.raises(ArqFormatError):
        encode_tree(tree)


def test_list_collections_still_encode_like_tuples() -> None:
    tree = feature_tree(4)
    (name, node), second = tree.children
    assert node.v4_ext is not None
    listed = _with_field(node, "data_blob_locs", list(node.data_blob_locs))
    listed = _with_field(listed, "xattrs_blob_locs", list(node.xattrs_blob_locs))
    listed = _with_field(
        listed, "v4_ext", _with_field(node.v4_ext, "holes", list(node.v4_ext.holes))
    )
    listed_tree = Tree(4, cast(tuple[tuple[str, Node], ...], [[name, listed], second]))
    assert encode_tree(listed_tree) == legacy_encode_tree(listed_tree) == encode_tree(tree)


# --- Microbenchmark ---------------------------------------------------------------------------


def _decode_all(decode: Callable[[bytes], Tree], raws: list[bytes]) -> None:
    for raw in raws:
        decode(raw)


def _encode_all(encode: Callable[[Tree], bytes], trees: list[Tree]) -> None:
    for tree in trees:
        encode(tree)


def _per_node_microseconds(work: Callable[[], None], nodes: int) -> float:
    best = float("inf")
    for _ in range(5):
        start = perf_counter()
        for _ in range(20):
            work()
        best = min(best, perf_counter() - start)
    return best / 20 / nodes * 1e6


def run_microbenchmark() -> None:
    """Best of 5 runs of 20 passes over 50 realistic 64-child trees per version."""
    rng = _rng(6)
    for version in VERSIONS:
        trees = [random_tree(rng, version, 64) for _ in range(50)]
        raws = [legacy_encode_tree(tree) for tree in trees]
        nodes = sum(len(tree.children) for tree in trees)
        rows = (
            (
                "decode",
                partial(_decode_all, legacy_decode_tree, raws),
                partial(_decode_all, decode_tree, raws),
            ),
            (
                "encode",
                partial(_encode_all, legacy_encode_tree, trees),
                partial(_encode_all, encode_tree, trees),
            ),
        )
        for label, legacy, current in rows:
            before = _per_node_microseconds(legacy, nodes)
            after = _per_node_microseconds(current, nodes)
            print(
                f"v{version} {label}: legacy {before:6.2f} us/node, "
                f"current {after:6.2f} us/node, speedup {before / after:4.1f}x"
            )


if __name__ == "__main__":
    run_microbenchmark()
