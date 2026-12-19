"""Strict Arq wire codecs. Storage locations are not logical filesystem names."""

from __future__ import annotations

import gzip
import io
import json
import math
import struct
import zlib
from collections.abc import Iterator, Sequence
from copy import deepcopy
from decimal import Decimal, InvalidOperation
from typing import Never, NotRequired, TypedDict, cast

import lz4.block

from .crypto import Arq7KeySet, decrypt_arqo, encrypt_arqo, is_arqo_encrypted
from .errors import ArqCryptoError, ArqFormatError, ArqUnsupportedRecordError
from .model import (
    BackupConfig,
    BackupFolderMeta,
    BackupRecordDoc,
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
from .storage import BLOB_NAMESPACES, validate_storage_rel_path

MAX_BLOB_SIZE = 512 * 1024 * 1024
MAX_RECORD_SIZE = 64 * 1024 * 1024
_MAX_COUNT = 1_000_000
_MAX_LOCATION = 1_000_000_000
_EMPTY_LZ4 = bytes(5)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        key.encode("utf-8")
        if key in result:
            raise ArqFormatError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_: str) -> Never:
    raise ArqFormatError("Invalid JSON number")


def _json_value(value: object) -> JsonValue:
    if isinstance(value, dict):
        return {require_str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, str):
        value.encode("utf-8")
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    return require_number(value)


def _roundtrip_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or Decimal(str(value)) != Decimal(text):
        raise ArqFormatError("JSON number does not round-trip")
    return value


def parse_json_strict(data: bytes | str) -> JsonValue:
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        raw: object = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
            parse_float=_roundtrip_float,
        )
        return _json_value(raw)
    except (ValueError, RecursionError, InvalidOperation) as exc:
        raise ArqFormatError("Malformed UTF-8 JSON") from exc


def require_object(value: JsonValue, name: str = "value") -> JsonObject:
    if not isinstance(value, dict):
        raise ArqFormatError(f"Expected object: {name}")
    return value


def require_list(value: JsonValue, name: str = "value") -> list[JsonValue]:
    if not isinstance(value, list):
        raise ArqFormatError(f"Expected array: {name}")
    return value


def require_str(value: object, name: str = "value") -> str:
    if not isinstance(value, str):
        raise ArqFormatError(f"Expected string: {name}")
    return value


def require_bool(value: object, name: str = "value") -> bool:
    if type(value) is not bool:
        raise ArqFormatError(f"Expected boolean: {name}")
    return value


def require_int(value: object, name: str = "value") -> int:
    if type(value) is not int:
        raise ArqFormatError(f"Expected integer: {name}")
    return value


def require_uint(value: object, name: str = "value", bits: int = 64) -> int:
    number = require_int(value, name)
    if not 0 <= number < 1 << bits:
        raise ArqFormatError(f"Expected u{bits}: {name}")
    return number


def require_number(value: object, name: str = "value") -> int | float:
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return value
    raise ArqFormatError(f"Expected finite number: {name}")


def _check_size(size: int, maximum: int) -> None:
    if size > min(maximum, MAX_BLOB_SIZE):
        raise ArqFormatError("Uncompressed size exceeds limit")


def lz4_compress_arq(data: bytes) -> bytes:
    _check_size(len(data), MAX_BLOB_SIZE)
    if not data:
        return _EMPTY_LZ4
    block: object = lz4.block.compress(data, store_size=False)
    if not isinstance(block, bytes):
        raise ArqFormatError("Invalid LZ4 encoder result")
    return len(data).to_bytes(4, "big") + block


def lz4_decompress_arq(data: bytes, max_size: int = MAX_BLOB_SIZE) -> bytes:
    if len(data) < 5:
        raise ArqFormatError("Truncated LZ4 block")
    size = int.from_bytes(data[:4], "big")
    _check_size(size, max_size)
    if size == 0:
        if data != _EMPTY_LZ4:
            raise ArqFormatError("Invalid empty LZ4 block")
        return b""
    try:
        decoded: object = lz4.block.decompress(data[4:], uncompressed_size=size)
    except lz4.block.LZ4BlockError as exc:
        raise ArqFormatError("Invalid LZ4 block") from exc
    if not isinstance(decoded, bytes) or len(decoded) != size:
        raise ArqFormatError("LZ4 length mismatch")
    return decoded


def _compression(value: int) -> CompressionType:
    if type(value) is not int or value not in (0, 1, 2):
        raise ArqFormatError("Unsupported compression type")
    return cast(CompressionType, value)


def compress_arq(data: bytes, compression_type: CompressionType) -> bytes:
    _check_size(len(data), MAX_BLOB_SIZE)
    kind = _compression(compression_type)
    if kind == 2:
        return lz4_compress_arq(data)
    return gzip.compress(data, mtime=0) if kind == 1 else data


def decompress_arq(
    data: bytes, compression_type: CompressionType, max_size: int = MAX_BLOB_SIZE
) -> bytes:
    kind = _compression(compression_type)
    if kind == 2:
        return lz4_decompress_arq(data, max_size)
    if kind == 1:
        if not data.startswith(b"\x1f\x8b"):
            raise ArqFormatError("Missing gzip header")
        _check_size(0, max_size)
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
                data = stream.read(min(max_size, MAX_BLOB_SIZE) + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ArqFormatError("Invalid gzip stream") from exc
    _check_size(len(data), max_size)
    return data


class BinaryReader:
    def __init__(self, raw: bytes) -> None:
        _check_size(len(raw), MAX_BLOB_SIZE)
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
        if size > min(_MAX_COUNT, self.remaining):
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


class BinaryWriter:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def _append(self, data: bytes) -> None:
        _check_size(len(self._buffer) + len(data), MAX_BLOB_SIZE)
        self._buffer.extend(data)

    def boolean(self, value: bool) -> None:
        self._append(b"\x01" if require_bool(value) else b"\x00")

    def _integer(self, value: int, size: int, signed: bool) -> None:
        try:
            self._append(require_int(value).to_bytes(size, "big", signed=signed))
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
        if value > _MAX_COUNT:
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


def _tree_version(version: int) -> TreeVersion:
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise ArqFormatError("Unsupported tree version")
    return cast(TreeVersion, version)


def _location_size(value: int) -> int:
    if not 0 <= value <= _MAX_LOCATION:
        raise ArqFormatError("Blob offset or length exceeds Arq reader bounds")
    return value


# Tree wire layout, big-endian. Booleans are single bytes that must be 0 or 1, so they are read
# as "B" and checked; struct's "?" would accept any non-zero byte. A string is a present flag
# followed, only when present, by a u64 length and that many UTF-8 bytes.
_TREE_HEADER = struct.Struct(">IQ")  # version, child count
_STRING_HEADER = struct.Struct(">BQ")  # present flag, UTF-8 length
_U64 = struct.Struct(">Q")
_LOCATION_TAIL = struct.Struct(">QQBI")  # offset, length, stretchEncryptionKey, compressionType
_NODE_OS_TYPE_AND_DATA_COUNT = struct.Struct(">IQ")
_NODE_SIZES_AND_TIMES = struct.Struct(">QQ6q")
# deleted, dev, ino, mode, nlink, uid, gid, rdev, flags, winAttrs
_NODE_STAT = struct.Struct(">BiQ4IiII")
_NODE_REPARSE = struct.Struct(">IB")  # reparseTag, reparsePointIsDirectory
_NODE_V4_EXT = struct.Struct(">qqIBBQQ")  # added sec/nsec, documentID, 2 flags, sparse size, holes
_SPARSE_HOLE = struct.Struct(">QQ")
_COMPRESSION_TYPES: tuple[CompressionType, CompressionType, CompressionType] = (0, 1, 2)


def _truncated() -> ArqFormatError:
    return ArqFormatError("Truncated binary data")


def _invalid_boolean() -> ArqFormatError:
    return ArqFormatError("Invalid boolean")


def _invalid_count() -> ArqFormatError:
    return ArqFormatError("Invalid array count")


# Tree readers take the buffer and a position and return the value with the next position.
# Reading past the end raises IndexError or struct.error, and bad UTF-8 raises
# UnicodeDecodeError; decode_tree turns all three into ArqFormatError.


def _read_string(raw: bytes, pos: int) -> tuple[str | None, int]:
    present = raw[pos]
    if not present:
        return None, pos + 1
    if present > 1:
        raise _invalid_boolean()
    length: int = _U64.unpack_from(raw, pos + 1)[0]
    start = pos + 1 + _U64.size
    stop = start + length
    if stop > len(raw):
        raise _truncated()
    return raw[start:stop].decode("utf-8"), stop


def _read_location(raw: bytes, pos: int, version: TreeVersion) -> tuple[BlobLoc, int]:
    blob_identifier, pos = _read_string(raw, pos)
    if blob_identifier is None:
        raise ArqFormatError("Expected string: blobIdentifier")
    is_packed = raw[pos]
    is_large_pack = 0
    if version >= 2:
        is_large_pack = raw[pos + 1]
        pos += 2
    else:
        pos += 1
    if (is_packed | is_large_pack) > 1:
        raise _invalid_boolean()
    relative_path, pos = _read_string(raw, pos)
    tail: tuple[int, ...] = _LOCATION_TAIL.unpack_from(raw, pos)
    offset, length, stretch, compression = tail
    if stretch > 1:
        raise _invalid_boolean()
    if offset > _MAX_LOCATION or length > _MAX_LOCATION:
        raise ArqFormatError("Blob offset or length exceeds Arq reader bounds")
    if compression > 2:
        raise ArqFormatError("Unsupported compression type")
    loc = BlobLoc(
        blob_identifier,
        is_packed == 1,
        is_large_pack == 1,
        relative_path,
        offset,
        length,
        stretch == 1,
        _COMPRESSION_TYPES[compression],
    )
    return loc, pos + _LOCATION_TAIL.size


def _read_locations(
    raw: bytes, pos: int, version: TreeVersion, count: int
) -> tuple[tuple[BlobLoc, ...], int]:
    if count > _MAX_COUNT or count > len(raw) - pos:
        raise _invalid_count()
    locs: list[BlobLoc] = []
    for _ in range(count):
        loc, pos = _read_location(raw, pos, version)
        locs.append(loc)
    return tuple(locs), pos


def _read_v4(raw: bytes, pos: int) -> tuple[NodeV4Ext, int]:
    fields: tuple[int, ...] = _NODE_V4_EXT.unpack_from(raw, pos)
    added_sec, added_nsec, document_id, has_document_id, is_sparse, sparse_size, hole_count = fields
    pos += _NODE_V4_EXT.size
    if (has_document_id | is_sparse) > 1:
        raise _invalid_boolean()
    holes: tuple[SparseHole, ...] = ()
    if hole_count:
        if hole_count > _MAX_COUNT or hole_count > len(raw) - pos:
            raise _invalid_count()
        stop = pos + hole_count * _SPARSE_HOLE.size
        if stop > len(raw):
            raise _truncated()
        hole_fields: Iterator[tuple[int, ...]] = _SPARSE_HOLE.iter_unpack(raw[pos:stop])
        holes = tuple(SparseHole(first, second) for first, second in hole_fields)
        pos = stop
    ext = NodeV4Ext(
        added_sec,
        added_nsec,
        document_id,
        has_document_id == 1,
        is_sparse == 1,
        sparse_size,
        holes,
    )
    return ext, pos


def _read_node(raw: bytes, pos: int, version: TreeVersion) -> tuple[Node, int]:
    is_tree = raw[pos]
    pos += 1
    tree_blob_loc = None
    if is_tree:
        if is_tree > 1:
            raise _invalid_boolean()
        tree_blob_loc, pos = _read_location(raw, pos, version)
    os_type_and_count: tuple[int, ...] = _NODE_OS_TYPE_AND_DATA_COUNT.unpack_from(raw, pos)
    computer_os_type, data_count = os_type_and_count
    pos += _NODE_OS_TYPE_AND_DATA_COUNT.size
    data_blob_locs: tuple[BlobLoc, ...] = ()
    if data_count:
        data_blob_locs, pos = _read_locations(raw, pos, version, data_count)
    has_acl = raw[pos]
    pos += 1
    acl_blob_loc = None
    if has_acl:
        if has_acl > 1:
            raise _invalid_boolean()
        acl_blob_loc, pos = _read_location(raw, pos, version)
    xattrs_count: int = _U64.unpack_from(raw, pos)[0]
    pos += _U64.size
    xattrs_blob_locs: tuple[BlobLoc, ...] = ()
    if xattrs_count:
        xattrs_blob_locs, pos = _read_locations(raw, pos, version, xattrs_count)
    sizes_and_times: tuple[int, ...] = _NODE_SIZES_AND_TIMES.unpack_from(raw, pos)
    size, files, mtime, mtime_ns, ctime, ctime_ns, crtime, crtime_ns = sizes_and_times
    pos += _NODE_SIZES_AND_TIMES.size
    user_name, pos = _read_string(raw, pos)
    group_name, pos = _read_string(raw, pos)
    stat: tuple[int, ...] = _NODE_STAT.unpack_from(raw, pos)
    deleted, dev, ino, mode, nlink, uid, gid, rdev, flags, win_attrs = stat
    pos += _NODE_STAT.size
    reparse_tag = 0
    reparse_point_is_directory = 0
    if version >= 2:
        reparse: tuple[int, ...] = _NODE_REPARSE.unpack_from(raw, pos)
        reparse_tag, reparse_point_is_directory = reparse
        pos += _NODE_REPARSE.size
    if (deleted | reparse_point_is_directory) > 1:
        raise _invalid_boolean()
    v4_ext = None
    if version == 4:
        v4_ext, pos = _read_v4(raw, pos)
    # Positional in Node field order: keyword arguments make this call about 40% slower.
    node = Node(
        is_tree == 1,
        tree_blob_loc,
        computer_os_type,
        data_blob_locs,
        acl_blob_loc,
        xattrs_blob_locs,
        size,
        files,
        mtime,
        mtime_ns,
        ctime,
        ctime_ns,
        crtime,
        crtime_ns,
        user_name,
        group_name,
        deleted == 1,
        dev,
        ino,
        mode,
        nlink,
        uid,
        gid,
        rdev,
        flags,
        win_attrs,
        reparse_tag,
        reparse_point_is_directory == 1,
        v4_ext,
    )
    return node, pos


def _require_ints(*values: int) -> tuple[int, ...]:
    """Reject bools and other int subclasses, which struct would silently pack as integers."""
    for value in values:
        if type(value) is not int:
            raise ArqFormatError("Expected integer: value")
    return values


def _require_bools(*values: object) -> None:
    for value in values:
        if type(value) is not bool:
            raise ArqFormatError("Expected boolean: value")


def _too_large() -> ArqFormatError:
    return ArqFormatError("Uncompressed size exceeds limit")


def _model_array(value: object, name: str) -> Sequence[object]:
    # Lists are accepted as before; anything else would otherwise leak TypeError from len().
    if not isinstance(value, (tuple, list)):
        raise ArqFormatError(f"Expected array: {name}")
    if len(value) > _MAX_COUNT:
        raise ArqFormatError("Array too large")
    return value


# Tree writers check the prospective size before every variable-length string and sparse hole,
# so a malformed tree is rejected with only a few fixed-width fields past MAX_BLOB_SIZE,
# instead of after encoding a whole child of up to a million locations.


def _write_string(out: bytearray, value: object) -> None:
    if value is None:
        out.append(0)
        return
    if not isinstance(value, str):
        raise ArqFormatError("Expected string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ArqFormatError("Invalid Unicode string") from exc
    if len(out) + _STRING_HEADER.size + len(encoded) > MAX_BLOB_SIZE:
        raise _too_large()
    out += _STRING_HEADER.pack(1, len(encoded))
    out += encoded


def _write_location(out: bytearray, version: TreeVersion, loc: object) -> None:
    if not isinstance(loc, BlobLoc):
        raise ArqFormatError("Expected BlobLoc")
    _require_bools(loc.is_packed, loc.stretch_encryption_key)
    offset, length = _require_ints(loc.offset, loc.length)
    if not (0 <= offset <= _MAX_LOCATION and 0 <= length <= _MAX_LOCATION):
        raise ArqFormatError("Blob offset or length exceeds Arq reader bounds")
    compression = _compression(loc.compression_type)
    _write_string(out, require_str(loc.blob_identifier))
    out.append(loc.is_packed)
    if version >= 2:
        out.append(require_bool(loc.is_large_pack))
    elif loc.is_large_pack:
        raise ArqFormatError("Tree v1 cannot represent large packs")
    _write_string(out, loc.relative_path)
    out += _LOCATION_TAIL.pack(offset, length, loc.stretch_encryption_key, compression)


def _write_v4(out: bytearray, ext: object) -> None:
    if not isinstance(ext, NodeV4Ext):
        raise ArqFormatError("Expected NodeV4Ext")
    added_sec, added_nsec, document_id = _require_ints(
        ext.added_time_sec, ext.added_time_nsec, ext.document_id
    )
    holes = _model_array(ext.holes, "holes")
    out += _NODE_V4_EXT.pack(
        added_sec,
        added_nsec,
        document_id,
        require_bool(ext.has_document_id),
        require_bool(ext.is_sparse),
        require_int(ext.sparse_logical_size),
        len(holes),
    )
    for hole in holes:
        if not isinstance(hole, SparseHole):
            raise ArqFormatError("Expected SparseHole")
        if len(out) + _SPARSE_HOLE.size > MAX_BLOB_SIZE:
            raise _too_large()
        out += _SPARSE_HOLE.pack(*_require_ints(hole.first, hole.second))


def _write_node(out: bytearray, version: TreeVersion, node: object) -> None:
    if not isinstance(node, Node):
        raise ArqFormatError("Expected Node")
    if node.is_tree != (node.tree_blob_loc is not None):
        raise ArqFormatError("Inconsistent tree location")
    out.append(require_bool(node.is_tree))
    if node.tree_blob_loc is not None:
        _write_location(out, version, node.tree_blob_loc)
    computer_os_type = require_uint(node.computer_os_type, "computerOSType", 32)
    data_blob_locs = _model_array(node.data_blob_locs, "dataBlobLocs")
    out += _NODE_OS_TYPE_AND_DATA_COUNT.pack(computer_os_type, len(data_blob_locs))
    for loc in data_blob_locs:
        _write_location(out, version, loc)
    out.append(node.acl_blob_loc is not None)
    if node.acl_blob_loc is not None:
        _write_location(out, version, node.acl_blob_loc)
    xattrs_blob_locs = _model_array(node.xattrs_blob_locs, "xattrsBlobLocs")
    out += _U64.pack(len(xattrs_blob_locs))
    for loc in xattrs_blob_locs:
        _write_location(out, version, loc)
    out += _NODE_SIZES_AND_TIMES.pack(
        *_require_ints(
            node.item_size,
            node.contained_files_count,
            node.modification_time_sec,
            node.modification_time_nsec,
            node.change_time_sec,
            node.change_time_nsec,
            node.creation_time_sec,
            node.creation_time_nsec,
        )
    )
    _write_string(out, node.user_name)
    _write_string(out, node.group_name)
    out += _NODE_STAT.pack(
        require_bool(node.deleted),
        *_require_ints(
            node.mac_st_dev,
            node.mac_st_ino,
            node.mac_st_mode,
            node.mac_st_nlink,
            node.mac_st_uid,
            node.mac_st_gid,
            node.mac_st_rdev,
            node.mac_st_flags,
            node.win_attrs,
        ),
    )
    if version >= 2:
        out += _NODE_REPARSE.pack(
            require_int(node.reparse_tag), require_bool(node.reparse_point_is_directory)
        )
    elif node.reparse_tag or node.reparse_point_is_directory:
        raise ArqFormatError("Tree v1 cannot represent reparse fields")
    if (version == 4) != (node.v4_ext is not None):
        raise ArqFormatError("Incompatible v4 extension")
    if node.v4_ext is not None:
        _write_v4(out, node.v4_ext)


def _child_name(name: object, seen: set[str]) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\x00" in name
        or name in seen
    ):
        raise ArqFormatError("Invalid or duplicate child name")
    seen.add(name)
    return name


def decode_tree(raw: bytes) -> Tree:
    _check_size(len(raw), MAX_BLOB_SIZE)
    try:
        header: tuple[int, ...] = _TREE_HEADER.unpack_from(raw, 0)
        version = _tree_version(header[0])
        pos = _TREE_HEADER.size
        count = header[1]
        if count > _MAX_COUNT or count > len(raw) - pos:
            raise _invalid_count()
        seen: set[str] = set()
        children: list[tuple[str, Node]] = []
        for _ in range(count):
            name, pos = _read_string(raw, pos)
            name = _child_name(name, seen)
            node, pos = _read_node(raw, pos, version)
            children.append((name, node))
    except (IndexError, struct.error) as exc:
        raise _truncated() from exc
    except UnicodeDecodeError as exc:
        raise ArqFormatError("Invalid UTF-8 string") from exc
    if pos != len(raw):
        raise ArqFormatError("Unexpected trailing bytes")
    return Tree(version, tuple(children))


def encode_tree(tree: Tree) -> bytes:
    version = _tree_version(tree.version)
    children = _model_array(tree.children, "children")
    out = bytearray(_TREE_HEADER.pack(version, len(children)))
    seen: set[str] = set()
    name: object
    node: object
    try:
        for child in children:
            if not isinstance(child, (tuple, list)) or len(child) != 2:
                raise ArqFormatError("Expected (name, node) child")
            name, node = child
            _write_string(out, _child_name(name, seen))
            _write_node(out, version, node)
            _check_size(len(out), MAX_BLOB_SIZE)
    except struct.error as exc:
        raise ArqFormatError("Integer outside wire range") from exc
    return bytes(out)


def _unwrap(data: bytes, keyset: Arq7KeySet | None, *, allow_plaintext: bool = False) -> bytes:
    """Encrypted sets require authenticated ARQO objects; never trust magic-byte sniffing."""
    if keyset is None:
        if is_arqo_encrypted(data):
            raise ArqCryptoError("Encrypted document requires keyset")
        return data
    if not is_arqo_encrypted(data):
        if allow_plaintext:
            return data
        raise ArqCryptoError("Unauthenticated plaintext document in an encrypted backup set")
    return decrypt_arqo(data, keyset)


def _json_bytes(obj: JsonObject) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode(
            "utf-8"
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise ArqFormatError("Cannot encode JSON document") from exc


def decode_backup_config(data: bytes) -> BackupConfig:
    obj = require_object(parse_json_strict(data))
    kind = require_int(obj.get("blobIdentifierType"), "blobIdentifierType")
    if kind not in (1, 2):
        raise ArqFormatError("Invalid blobIdentifierType")
    return BackupConfig(
        backup_name=require_str(obj.get("backupName"), "backupName"),
        computer_name=require_str(obj.get("computerName"), "computerName"),
        is_encrypted=require_bool(obj.get("isEncrypted"), "isEncrypted"),
        blob_identifier_type=1 if kind == 1 else 2,
    )


def encode_backup_config(obj: JsonObject) -> bytes:
    data = _json_bytes(obj)
    decode_backup_config(data)
    return data


def decode_metadata_json(
    data: bytes, keyset: Arq7KeySet | None, *, allow_plaintext: bool = False
) -> JsonValue:
    return parse_json_strict(_unwrap(data, keyset, allow_plaintext=allow_plaintext))


def decode_backup_folder(data: bytes, keyset: Arq7KeySet | None = None) -> BackupFolderMeta:
    obj = require_object(decode_metadata_json(data, keyset))
    storage_class = obj.get("storageClass")
    if (
        storage_class is not None
        and type(storage_class) is not int
        and not isinstance(storage_class, str)
    ):
        raise ArqFormatError("Invalid storageClass")
    return BackupFolderMeta(
        local_path=require_str(obj.get("localPath"), "localPath"),
        name=require_str(obj.get("name"), "name"),
        storage_class=storage_class,
    )


def encode_backup_folder(obj: JsonObject, keyset: Arq7KeySet | None = None) -> bytes:
    data = _json_bytes(obj)
    decode_backup_folder(data)
    return encrypt_arqo(data, keyset) if keyset else data


def _location_json(value: JsonValue, plan: str, extra_namespaces: frozenset[str]) -> BlobLoc:
    obj = require_object(value, "BlobLoc")
    identifier = require_str(obj.get("blobIdentifier"), "blobIdentifier")
    if not identifier:
        raise ArqFormatError("Empty blobIdentifier")
    path = require_str(obj.get("relativePath"), "relativePath")
    validate_storage_rel_path(path, plan, namespaces=BLOB_NAMESPACES | extra_namespaces)
    return BlobLoc(
        blob_identifier=identifier,
        is_packed=require_bool(obj.get("isPacked"), "isPacked"),
        is_large_pack=require_bool(obj.get("isLargePack", False), "isLargePack"),
        relative_path=path,
        offset=_location_size(require_uint(obj.get("offset"), "offset")),
        length=_location_size(require_uint(obj.get("length"), "length")),
        stretch_encryption_key=require_bool(
            obj.get("stretchEncryptionKey"), "stretchEncryptionKey"
        ),
        compression_type=_compression(require_int(obj.get("compressionType"), "compressionType")),
    )


def _optional_str(obj: JsonObject, key: str) -> str | None:
    return require_str(obj[key], key) if key in obj else None


def _root_node(value: JsonValue, plan: str, extra_namespaces: frozenset[str]) -> Node:
    obj = require_object(value, "node")
    if obj.get("isTree") is not True or "treeBlobLoc" not in obj:
        raise ArqUnsupportedRecordError("Missing native root tree")

    def locations(name: str) -> tuple[BlobLoc, ...]:
        return tuple(
            _location_json(v, plan, extra_namespaces) for v in require_list(obj.get(name, []), name)
        )

    def unsigned(name: str, bits: int = 32) -> int:
        return require_uint(obj.get(name, 0), name, bits)

    def signed(name: str, bits: int = 64) -> int:
        number = require_int(obj.get(name, 0), name)
        limit = 1 << (bits - 1)
        if not -limit <= number < limit:
            raise ArqFormatError(f"Expected i{bits}: {name}")
        return number

    return Node(
        is_tree=True,
        tree_blob_loc=_location_json(obj["treeBlobLoc"], plan, extra_namespaces),
        computer_os_type=unsigned("computerOSType"),
        data_blob_locs=locations("dataBlobLocs"),
        acl_blob_loc=_location_json(obj["aclBlobLoc"], plan, extra_namespaces)
        if "aclBlobLoc" in obj
        else None,
        xattrs_blob_locs=locations("xattrsBlobLocs"),
        item_size=unsigned("itemSize", 64),
        contained_files_count=unsigned("containedFilesCount", 64),
        modification_time_sec=signed("modificationTime_sec"),
        modification_time_nsec=signed("modificationTime_nsec"),
        change_time_sec=signed("changeTime_sec"),
        change_time_nsec=signed("changeTime_nsec"),
        creation_time_sec=signed("creationTime_sec"),
        creation_time_nsec=signed("creationTime_nsec"),
        user_name=_optional_str(obj, "userName"),
        group_name=_optional_str(obj, "groupName"),
        deleted=require_bool(obj.get("deleted", False), "deleted"),
        mac_st_dev=signed("mac_st_dev", 32),
        mac_st_ino=unsigned("mac_st_ino", 64),
        mac_st_mode=unsigned("mac_st_mode"),
        mac_st_nlink=unsigned("mac_st_nlink"),
        mac_st_uid=unsigned("mac_st_uid"),
        mac_st_gid=unsigned("mac_st_gid"),
        mac_st_rdev=signed("mac_st_rdev", 32),
        mac_st_flags=unsigned("mac_st_flags"),
        win_attrs=unsigned("winAttrs"),
        reparse_tag=unsigned("reparseTag"),
        reparse_point_is_directory=require_bool(
            obj.get("reparsePointIsDirectory", False), "reparsePointIsDirectory"
        ),
    )


def parse_backup_record_json(
    obj: JsonObject,
    *,
    expected_plan_uuid: str | None = None,
    expected_folder_uuid: str | None = None,
    extra_namespaces: frozenset[str] = frozenset(),
) -> BackupRecordDoc:
    version = require_int(obj.get("version"), "version")
    copied = obj.get("copiedFromCommit", False)
    if version not in (100, 101) or type(copied) not in (bool, int) or copied:
        raise ArqUnsupportedRecordError("Unsupported legacy or copied backup record")
    if not isinstance(obj.get("node"), dict):
        raise ArqUnsupportedRecordError("Missing native root node")
    plan = require_str(obj.get("backupPlanUUID"), "backupPlanUUID")
    folder = require_str(obj.get("backupFolderUUID"), "backupFolderUUID")
    if (
        not plan
        or not folder
        or (expected_plan_uuid is not None and plan != expected_plan_uuid)
        or (expected_folder_uuid is not None and folder != expected_folder_uuid)
    ):
        raise ArqUnsupportedRecordError("Record identity mismatch")
    path = require_str(obj["relativePath"], "relativePath") if "relativePath" in obj else None
    if path is not None:
        if not path.startswith("/"):
            raise ArqUnsupportedRecordError("Unexpected record location")
        parts = validate_storage_rel_path(path, plan, namespaces=frozenset({"backupfolders"}))
        if (
            len(parts) != 6
            or parts[2:4] != (folder, "backuprecords")
            or not parts[-1].endswith(".backuprecord")
        ):
            raise ArqUnsupportedRecordError("Unexpected record location")
    try:
        node = _root_node(obj["node"], plan, extra_namespaces)
    except ArqFormatError as exc:
        raise ArqUnsupportedRecordError("Invalid native root node") from exc
    return BackupRecordDoc(
        version=100 if version == 100 else 101,
        local_path=require_str(obj.get("localPath"), "localPath"),
        backup_folder_uuid=folder,
        backup_plan_uuid=plan,
        creation_date=require_number(obj.get("creationDate"), "creationDate"),
        is_complete=require_bool(obj.get("isComplete"), "isComplete"),
        node=node,
        node_tree_version=_tree_version(require_int(obj["nodeTreeVersion"], "nodeTreeVersion"))
        if "nodeTreeVersion" in obj
        else None,
        relative_path=path,
        original=obj,
    )


def decode_record_object(data: bytes, keyset: Arq7KeySet | None = None) -> JsonObject:
    """Read the envelope separately so inventory can count non-native snapshots."""
    raw = lz4_decompress_arq(_unwrap(data, keyset), MAX_RECORD_SIZE)
    return require_object(parse_json_strict(raw))


def decode_backup_record(
    data: bytes,
    keyset: Arq7KeySet | None = None,
    *,
    expected_plan_uuid: str | None = None,
    expected_folder_uuid: str | None = None,
    extra_namespaces: frozenset[str] = frozenset(),
) -> BackupRecordDoc:
    return parse_backup_record_json(
        decode_record_object(data, keyset),
        expected_plan_uuid=expected_plan_uuid,
        expected_folder_uuid=expected_folder_uuid,
        extra_namespaces=extra_namespaces,
    )


class BlobLocJSON(TypedDict):
    blobIdentifier: str
    isPacked: bool
    isLargePack: NotRequired[bool]
    relativePath: str
    offset: int
    length: int
    stretchEncryptionKey: bool
    compressionType: CompressionType


def _patch_location(original: JsonObject, loc: BlobLoc) -> JsonObject:
    result: BlobLocJSON = {
        "blobIdentifier": loc.blob_identifier,
        "isPacked": loc.is_packed,
        "relativePath": require_str(loc.relative_path),
        "offset": loc.offset,
        "length": loc.length,
        "stretchEncryptionKey": loc.stretch_encryption_key,
        "compressionType": loc.compression_type,
    }
    if "isLargePack" in original or loc.is_large_pack:
        result["isLargePack"] = loc.is_large_pack
    # TypedDict values are object-typed when iterated, but all fields above are JSON scalars.
    return {**original, **cast(JsonObject, result)}


def patch_backup_record_json(
    doc: BackupRecordDoc, node: Node, *, extra_namespaces: frozenset[str] = frozenset()
) -> JsonObject:
    """Patch totals and locations only, preserving unknown metadata even within locations."""
    obj = deepcopy(doc.original)
    root = require_object(obj.get("node"))
    for name, value in (
        ("itemSize", node.item_size),
        ("containedFilesCount", node.contained_files_count),
    ):
        if name in root or value:
            root[name] = value
    for name, loc in (("treeBlobLoc", node.tree_blob_loc), ("aclBlobLoc", node.acl_blob_loc)):
        if loc is None:
            root.pop(name, None)
        else:
            root[name] = _patch_location(require_object(root.get(name, {})), loc)
    for name, locs in (
        ("dataBlobLocs", node.data_blob_locs),
        ("xattrsBlobLocs", node.xattrs_blob_locs),
    ):
        if name not in root and not locs:
            continue
        previous = require_list(root.get(name, []))
        if len(previous) != len(locs):
            raise ArqFormatError("Cannot remap root location metadata across different counts")
        root[name] = [
            _patch_location(require_object(old), new)
            for old, new in zip(previous, locs, strict=True)
        ]
    if _root_node(root, doc.backup_plan_uuid, extra_namespaces) != node:
        raise ArqFormatError("Unsupported root metadata change")
    return obj


def encode_backup_record(
    record: JsonObject | BackupRecordDoc,
    keyset: Arq7KeySet | None = None,
    *,
    extra_namespaces: frozenset[str] = frozenset(),
) -> bytes:
    obj = (
        patch_backup_record_json(record, record.node, extra_namespaces=extra_namespaces)
        if isinstance(record, BackupRecordDoc)
        else record
    )
    parse_backup_record_json(obj, extra_namespaces=extra_namespaces)
    raw = _json_bytes(obj)
    _check_size(len(raw), MAX_RECORD_SIZE)
    block = lz4_compress_arq(raw)
    return encrypt_arqo(block, keyset) if keyset else block
