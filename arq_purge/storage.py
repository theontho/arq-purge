"""Storage namespaces and filesystem primitives for private, separate staging roots."""

from __future__ import annotations

import ctypes
import os
import secrets
import shutil
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from .errors import ArqSafetyError
from .model import PathParts

PACK_NAMESPACES = frozenset({"blobpacks", "largeblobpacks", "treepacks"})
UNPACKED_NAMESPACES = frozenset({"standardobjects", "standardiaobjects"})
BLOB_NAMESPACES = PACK_NAMESPACES | UNPACKED_NAMESPACES
IGNORED_ENTRIES = frozenset({".DS_Store", "@eaDir"})
_IGNORED_FOLDED = frozenset(name.casefold() for name in IGNORED_ENTRIES)
_STAGING: dict[Path, os.stat_result] = {}
_MANAGED = (Path("/Library/Application Support/ArqAgent"),)
# Live Arq storage locations (SFTP/NAS paths, SMB mounts) that must never be read as a
# rewrite source or used as output: colon-separated absolute paths.
MANAGED_ROOTS_ENV = "ARQ_PURGE_MANAGED_ROOTS"


def managed_roots() -> tuple[Path, ...]:
    extra = tuple(Path(item) for item in os.environ.get(MANAGED_ROOTS_ENV, "").split(":") if item)
    for root in extra:
        if not root.is_absolute():
            raise ArqSafetyError(f"{MANAGED_ROOTS_ENV} entries must be absolute paths")
    return _MANAGED + extra


def validate_storage_rel_path(
    path: str, expected_plan_uuid: str, *, namespaces: frozenset[str] = BLOB_NAMESPACES
) -> PathParts:
    """Return safe components relative to the target, without a leading root component."""
    parts = tuple(path.split("/"))
    if (
        len(parts) < 4
        or parts[0] != ""
        or parts[1] != expected_plan_uuid
        or parts[2] not in namespaces
        or "\x00" in path
        or "\\" in path
        or any(part in ("", ".", "..") or part.casefold() in _IGNORED_FOLDED for part in parts[1:])
    ):
        raise ArqSafetyError("Invalid storage path, plan or namespace")
    return parts[1:]


def _check_unmanaged(path: Path) -> None:
    # Check lexically before performing even a stat on a protected location.
    folded = Path(str(path).casefold())
    volume = Path("/system/volumes/data")
    if folded.is_relative_to(volume):
        folded = Path("/") / folded.relative_to(volume)
    for managed in managed_roots():
        if folded.is_relative_to(str(managed).casefold()):
            raise ArqSafetyError("Refusing Arq-managed location")


def _absolute(path: Path) -> Path:
    if ".." in path.parts or "\x00" in str(path):
        raise ArqSafetyError("Invalid filesystem path")
    return Path("/" + os.path.abspath(path).lstrip("/"))


def _canonical(path: Path, *, allow_managed: bool = False) -> Path:
    path = _absolute(path)
    if not allow_managed:
        _check_unmanaged(path)
    # Reject aliases rather than resolving through potentially managed symlink targets.
    for component in (*reversed(path.parents), path):
        if component.is_symlink():
            raise ArqSafetyError("Symlink in root path")
    resolved = path.resolve()
    if not allow_managed:
        _check_unmanaged(resolved)
    return resolved


def validate_source_and_output_roots(
    source_root: Path, output_root: Path, *, allow_managed_source: bool = False
) -> None:
    """Preflight only: no destination directory is created."""
    _check_unmanaged(_absolute(output_root))
    source = _canonical(source_root, allow_managed=allow_managed_source)
    output = _canonical(output_root)
    if source.is_relative_to(output) or output.is_relative_to(source):
        raise ArqSafetyError("Source and output overlap")
    try:
        source_stat = os.stat(source, follow_symlinks=False)
        if not stat.S_ISDIR(source_stat.st_mode):
            raise ArqSafetyError("Source must be a directory")
        for candidate in (output, *output.parents):
            try:
                info = os.stat(candidate, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if os.path.samestat(info, source_stat):
                raise ArqSafetyError("Output aliases or descends from source")
            if candidate == output or not stat.S_ISDIR(info.st_mode):
                raise ArqSafetyError("Output must be a new directory")
    except OSError as exc:
        raise ArqSafetyError("Cannot validate roots") from exc


def validate_manifest_path(path: Path, source_root: Path, output_root: Path | None) -> None:
    """Check before rewrite and again once the output has a physical identity.

    Also used for removal reports, which are allowed in dry-run (no output root)."""
    try:
        manifest = _canonical(path)
        source = _canonical(source_root)
        output = _canonical(output_root) if output_root is not None else source
        for root in (source, output):
            if manifest.is_relative_to(root) or root.is_relative_to(manifest):
                raise ArqSafetyError("Manifest overlaps a backup root")
        try:
            os.stat(manifest, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ArqSafetyError("Manifest already exists")
        roots = [os.stat(source, follow_symlinks=False)]
        try:
            roots.append(os.stat(output, follow_symlinks=False))
        except FileNotFoundError:
            # The future output may have a different spelling through a parent alias.
            if manifest.name.casefold() == output.name.casefold() and os.path.samestat(
                os.stat(manifest.parent), os.stat(output.parent)
            ):
                raise ArqSafetyError("Manifest aliases output") from None
        for ancestor in manifest.parents:
            info = os.stat(ancestor, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode) or any(os.path.samestat(info, r) for r in roots):
                raise ArqSafetyError("Unsafe manifest parent or backup root alias")
    except OSError as exc:
        raise ArqSafetyError("Cannot validate manifest destination") from exc


@contextmanager
def _directory_fd(path: Path, *, allow_managed: bool = False) -> Iterator[int]:
    path = _absolute(path)
    if not allow_managed:
        _check_unmanaged(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise ArqSafetyError(
                    "Unsafe or inaccessible directory (symlinked path components are refused; "
                    "on macOS use /private/tmp rather than /tmp)"
                ) from exc
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_regular_file(path: Path, *, allow_managed_source: bool = False) -> Iterator[BinaryIO]:
    """Pin each parent without following symlinks and reject nonregular leaves."""
    path = _absolute(path)
    if not allow_managed_source:
        _check_unmanaged(path)
    with _directory_fd(path.parent, allow_managed=allow_managed_source) as parent:
        try:
            entry = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(entry.st_mode):
                raise ArqSafetyError("Expected regular file")
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except OSError as exc:
            raise ArqSafetyError("Unsafe or inaccessible file") from exc
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not os.path.samestat(entry, before):
                raise ArqSafetyError("File changed during open")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                yield stream
            after = os.fstat(fd)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise ArqSafetyError("Source changed during read")
        finally:
            os.close(fd)


def create_private_staging_dir(output_root: Path) -> Path:
    """Create an unpublished sibling on the destination filesystem after preflight."""
    output = _absolute(output_root)
    _check_unmanaged(output)
    name = ".arq-staging-" + secrets.token_hex(16)
    with _directory_fd(output.parent) as parent:
        os.mkdir(name, mode=0o700, dir_fd=parent)
        _STAGING[output.parent / name] = os.stat(name, dir_fd=parent, follow_symlinks=False)
    return output.parent / name


@contextmanager
def atomic_writer(path: Path) -> Iterator[BinaryIO]:
    """Publish a new file exclusively and sync its parent directory."""
    path = _absolute(path)
    _check_unmanaged(path)
    temp = ".arq-tmp-" + secrets.token_hex(16)
    with _directory_fd(path.parent) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(temp, flags, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                yield stream
                stream.flush()
                os.fsync(stream.fileno())
            _rename_noreplace(parent, temp, path.name)
            os.fsync(parent)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temp, dir_fd=parent)


def validate_component(name: str) -> None:
    if name in ("", ".", "..") or any(c in name for c in ("/", "\\", "\0")):
        raise ArqSafetyError("Invalid storage component")


def _directory_entries(parent: int) -> Iterator[tuple[str, os.stat_result]]:
    for name in sorted(os.listdir(parent)):
        if name in IGNORED_ENTRIES:
            continue
        validate_component(name)
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ArqSafetyError("Unsafe directory entry")
        yield name, info


def list_directory(
    path: Path, *, allow_managed_source: bool = False
) -> tuple[list[str], list[str]]:
    """Return directory and regular-file names, rejecting aliases and special files."""
    directories: list[str] = []
    files: list[str] = []
    with _directory_fd(path, allow_managed=allow_managed_source) as parent:
        for name, info in _directory_entries(parent):
            if stat.S_ISDIR(info.st_mode):
                directories.append(name)
            else:
                files.append(name)
    return directories, files


def regular_file_stats(
    path: Path, *, allow_managed_source: bool = False
) -> Iterator[tuple[Path, os.stat_result]]:
    pending = [path]
    while pending:
        current = pending.pop()
        with _directory_fd(current, allow_managed=allow_managed_source) as parent:
            for name, info in _directory_entries(parent):
                if stat.S_ISDIR(info.st_mode):
                    pending.append(current / name)
                else:
                    yield current / name, info


def file_version(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def record_inventory_stats(
    root: Path, plan_uuid: str, *, allow_managed_source: bool, include_objects: bool = False
) -> dict[PathParts, tuple[int, ...]]:
    """Fingerprint plan files, record and history trees; optionally all staged files."""
    validate_component(plan_uuid)
    plan = root / plan_uuid
    result: dict[PathParts, tuple[int, ...]] = {}
    pending = [plan]
    try:
        while pending:
            current = pending.pop()
            with _directory_fd(current, allow_managed=allow_managed_source) as parent:
                for name, info in _directory_entries(parent):
                    path = current / name
                    directory = stat.S_ISDIR(info.st_mode)
                    if directory:
                        if (
                            current == plan
                            and not include_objects
                            and name not in ("backupfolders", "keyset_history")
                        ):
                            continue
                        pending.append(path)
                    result[path.relative_to(plan).parts] = (int(directory), *file_version(info))
    except OSError as exc:
        raise ArqSafetyError("Cannot validate source inventory") from exc
    return result


def check_distinct_roots_and_live_inventory(
    source_root: Path, live_root: Path, new_root: Path, plan_uuid: str
) -> None:
    """Compare portable file stats and directory membership without opening any files."""

    validate_component(plan_uuid)
    roots = (source_root, live_root, new_root)
    if len({_absolute(root) for root in roots}) != len(roots):
        raise ArqSafetyError("Snapshot, live and replacement roots must be distinct")
    identities: set[tuple[int, int]] = set()
    for root in roots:
        with _directory_fd(root / plan_uuid, allow_managed=root == live_root) as fd:
            info = os.fstat(fd)
            identities.add((info.st_dev, info.st_ino))
    if len(identities) != len(roots):
        raise ArqSafetyError("Snapshot, live and replacement plan directories must be distinct")

    def portable(root: Path, *, managed: bool) -> dict[PathParts, tuple[int, ...]]:
        stats = record_inventory_stats(root, plan_uuid, allow_managed_source=managed)
        if not stats.get(("backupfolders",), (0,))[0] or ("backupconfig.json",) not in stats:
            raise ArqSafetyError("Missing plan inventory")
        return {parts: () if version[0] else version[3:5] for parts, version in stats.items()}

    if portable(source_root, managed=False) != portable(live_root, managed=True):
        raise ArqSafetyError("Live inventory differs from snapshot; abort cutover and rebuild")


def staged_directory(root: Path, parts: PathParts) -> Path:
    current = root
    for part in parts:
        validate_component(part)
        with _directory_fd(current) as parent:
            with suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=parent)
            if not stat.S_ISDIR(os.stat(part, dir_fd=parent, follow_symlinks=False).st_mode):
                raise ArqSafetyError("Unsafe staging directory")
        current /= part
    return current


def stage_bytes(root: Path, parts: PathParts, data: bytes) -> None:
    validate_component(parts[-1])
    parent = staged_directory(root, parts[:-1])
    with atomic_writer(parent / parts[-1]) as stream:
        stream.write(data)


def link_verified_file(
    source: Path, target: Path, verified: os.stat_result, *, allow_managed_source: bool = False
) -> None:
    """Explicit hardlinks require both source and output to remain immutable."""
    with (
        _directory_fd(source.parent, allow_managed=allow_managed_source) as src,
        _directory_fd(target.parent) as dst,
    ):
        entry = os.stat(source.name, dir_fd=src, follow_symlinks=False)
        if (
            not stat.S_ISREG(entry.st_mode)
            or entry.st_dev != os.fstat(dst).st_dev
            or not os.path.samestat(entry, verified)
            or entry.st_size != verified.st_size
            or entry.st_mtime_ns != verified.st_mtime_ns
            or entry.st_ctime_ns != verified.st_ctime_ns
        ):
            raise ArqSafetyError("Unsafe hardlink or changed source")
        os.link(source.name, target.name, src_dir_fd=src, dst_dir_fd=dst, follow_symlinks=False)
        linked = os.stat(target.name, dir_fd=dst, follow_symlinks=False)
        if (
            not os.path.samestat(linked, verified)
            or linked.st_mtime_ns != verified.st_mtime_ns
            or linked.st_size != verified.st_size
        ):
            raise ArqSafetyError("Source changed during link")
        os.fsync(dst)


def _require_owned(staging: Path, parent: int) -> None:
    expected = _STAGING.get(staging)
    if expected is None or not os.path.samestat(
        expected, os.stat(staging.name, dir_fd=parent, follow_symlinks=False)
    ):
        raise ArqSafetyError("Unrecognized staging directory")


def cleanup_staging_dir(staging_dir: Path) -> None:
    staging = _absolute(staging_dir)
    with _directory_fd(staging.parent) as parent:
        # A durability error can arrive after the exclusive rename has committed.
        if staging not in _STAGING:
            try:
                os.stat(staging.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
        _require_owned(staging, parent)
        if not shutil.rmtree.avoids_symlink_attacks:
            raise ArqSafetyError("Safe staging cleanup unavailable")
        shutil.rmtree(staging.name, dir_fd=parent)
        del _STAGING[staging]


def _make_contents_group_readable(directory: int) -> None:
    for name, info in _directory_entries(directory):
        is_dir = stat.S_ISDIR(info.st_mode)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=directory)
        try:
            current = os.fstat(fd)
            if not os.path.samestat(current, info):
                raise ArqSafetyError("Staging entry changed during publication")
            if is_dir:
                _make_contents_group_readable(fd)
                os.fchmod(fd, 0o750)
            elif current.st_nlink != 1:
                raise ArqSafetyError("Cannot change permissions of a hardlinked file")
            else:
                os.fchmod(fd, 0o640)
        finally:
            os.close(fd)


def prepare_group_readable_staging(staging_dir: Path) -> None:
    """Change descendants before final source revalidation; keep the root private."""
    staging = _absolute(staging_dir)
    with _directory_fd(staging) as directory:
        expected = _STAGING.get(staging)
        if expected is None or not os.path.samestat(os.fstat(directory), expected):
            raise ArqSafetyError("Unrecognized staging directory")
        _make_contents_group_readable(directory)


def publish_staging_dir(
    staging_dir: Path, output_root: Path, *, group_readable: bool = False
) -> None:
    """Use a kernel no-replace operation, never a racy exists/rename pair."""
    staging, output = _absolute(staging_dir), _absolute(output_root)
    _check_unmanaged(output)
    if staging.parent != output.parent:
        raise ArqSafetyError("Staging must be an output sibling")
    with _directory_fd(staging.parent) as parent:
        _require_owned(staging, parent)
        if group_readable:
            with _directory_fd(staging) as directory:
                if not os.path.samestat(os.fstat(directory), _STAGING[staging]):
                    raise ArqSafetyError("Unrecognized staging directory")
                os.fchmod(directory, 0o750)
            _require_owned(staging, parent)
        _rename_noreplace(parent, staging.name, output.name)
        del _STAGING[staging]
        try:
            os.fsync(parent)
        except OSError as exc:
            raise ArqSafetyError("Output already published, but parent sync failed") from exc


def _rename_noreplace(parent: int, source: str, target: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin" and hasattr(libc, "renameatx_np"):
        rename, flag = libc.renameatx_np, 4  # RENAME_EXCL
    elif sys.platform == "linux" and hasattr(libc, "renameat2"):
        rename, flag = libc.renameat2, 1  # RENAME_NOREPLACE
    else:
        raise ArqSafetyError("Atomic no-replace rename unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(target), flag) != 0:
        raise ArqSafetyError("Cannot exclusively publish output") from OSError(
            ctypes.get_errno(), "rename"
        )
