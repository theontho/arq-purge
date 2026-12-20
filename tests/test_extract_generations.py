"""Unit tests for scripts/extract_generations.py write_sparse and scripts/patch_tree.py
copy_sparse: Arq data blobs carry a sparse file's holes as zeros."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from arq_purge.model import NodeV4Ext, SparseHole

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


extract = load_script("extract_generations")
patch_tree = load_script("patch_tree")

# 8 data, 16 hole (split across the blob boundary), 8 data, 12 trailing hole.
LOGICAL = b"a" * 8 + bytes(16) + b"b" * 8 + bytes(12)
HOLES = (SparseHole(8, 16), SparseHole(32, 12))


def write(tmp_path: Path, chunks: list[bytes], ext: NodeV4Ext) -> tuple[Path, str]:
    dest = tmp_path / "sparse.img"
    content = hashlib.sha256()
    with dest.open("wb") as stream:
        extract.write_sparse(stream, chunks, ext, content, "/sparse.img")
    return dest, content.hexdigest()


def test_write_sparse_seeks_over_holes_and_hashes_logical_content(tmp_path: Path) -> None:
    ext = NodeV4Ext(is_sparse=True, sparse_logical_size=len(LOGICAL), holes=HOLES)
    dest, digest = write(tmp_path, [LOGICAL[:12], LOGICAL[12:30], LOGICAL[30:]], ext)
    assert dest.read_bytes() == LOGICAL
    assert digest == hashlib.sha256(LOGICAL).hexdigest()


@pytest.mark.parametrize(
    ("ext", "message"),
    [
        (NodeV4Ext(True, 0, 0, False, True, len(LOGICAL), (SparseHole(4, 8),)), "hole holds data"),
        (NodeV4Ext(True, 0, 0, False, True, len(LOGICAL) + 1, HOLES), "not its logical size"),
        (NodeV4Ext(True, 0, 0, False, True, len(LOGICAL), HOLES[::-1]), "out of order"),
        (NodeV4Ext(True, 0, 0, False, True, 40, HOLES), "out of order or bounds"),
    ],
)
def test_write_sparse_rejects_misread_layouts(tmp_path: Path, ext: NodeV4Ext, message: str) -> None:
    with pytest.raises(SystemExit, match=message):
        write(tmp_path, [LOGICAL], ext)


def test_copy_sparse_keeps_content_and_metadata(tmp_path: Path) -> None:
    source = tmp_path / "source.img"
    source.write_bytes(b"x" + bytes(3 << 20) + b"y")
    source.chmod(0o640)
    dest = tmp_path / "dest.img"
    patch_tree.copy_sparse(source, dest)
    assert dest.read_bytes() == source.read_bytes()
    assert dest.stat().st_mode == source.stat().st_mode
    assert dest.stat().st_mtime_ns == source.stat().st_mtime_ns
