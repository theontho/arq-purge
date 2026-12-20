"""Exercise the two-host lease handshake without a NAS or benchmark data."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

RUN_STEP = Path(__file__).resolve().parents[1] / "bench/run_step.py"


@pytest.fixture
def fake_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    scripts = {
        "route": """if [ -e "$READY_MARKER" ] && [ -n "$SWITCH_ROUTE" ]; then
            printf '  interface: en0\\n'
        else
            printf '  interface: en14\\n'
        fi
        """,
        "ssh": f"""#!{sys.executable}
import os, shlex, sys
with open(os.environ['READY_MARKER'], 'w'):
    pass
if os.environ.get('LOSE_LEASE'):
    print('BENCH_STORAGE_READY', flush=True)
    sys.stdin.readline()
    sys.exit(1)
args = shlex.split(sys.argv[-1])
command = args[args.index('--') + 1:]
os.execvp(command[0], command)
""",
    }
    for name, script in scripts.items():
        path = tmp_path / name
        path.write_text(script if name == "ssh" else "#!/bin/sh\n" + script)
        path.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("READY_MARKER", str(tmp_path / "lease-ready"))
    monkeypatch.setenv("BENCH_HOST", "storage.test")
    monkeypatch.setenv("BENCH_WIRED_INTERFACE", "en14")
    monkeypatch.setenv("COMPUTE_LEASE_CORES", "4")
    return tmp_path


def run_step(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RUN_STEP), *args],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


def test_wired_remote_step_preserves_command_status(fake_hosts: Path) -> None:
    result = run_step("--remote", "check", "/bin/sh", "-c", "printf 'output with spaces'; exit 7")
    assert (fake_hosts / "lease-ready").exists()
    assert result.returncode == 7
    assert result.stdout == "output with spaces"


def test_route_change_during_queue_aborts_before_command(
    fake_hosts: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SWITCH_ROUTE", "yes")
    result = run_step("--remote", "purge", "touch", str(fake_hosts / "command-ran"))
    assert (fake_hosts / "lease-ready").exists()
    assert result.returncode == 125
    assert "expected en14, got en0" in result.stderr
    assert not (fake_hosts / "command-ran").exists()


def test_local_step_requires_local_lease(fake_hosts: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COMPUTE_LEASE_CORES")
    result = run_step("backup", "touch", str(fake_hosts / "command-ran"))
    assert result.returncode == 125
    assert "under a local agent-coord lease" in result.stderr
    assert not (fake_hosts / "lease-ready").exists()
    assert not (fake_hosts / "command-ran").exists()


def test_local_step_aborts_when_storage_lease_disappears(
    fake_hosts: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOSE_LEASE", "yes")
    result = run_step("backup", "sleep", "30")
    assert (fake_hosts / "lease-ready").exists()
    assert result.returncode == 125
    assert "storage lease was lost" in result.stderr
