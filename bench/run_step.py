#!/usr/bin/env python3
"""Run one benchmark step with a wired route and a storage-host bench lease.

Invoke from a local agent-coord run. The remote lease signals readiness before
we check the Mac's route; a queue wait must never stale that check.
"""

from __future__ import annotations

import argparse
import os
import shlex
import signal
import subprocess
import sys
import threading
from contextlib import suppress

SSH_OPTIONS = [
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "ServerAliveInterval=30",
    "-o",
    "ServerAliveCountMax=3",
]
READY = "BENCH_STORAGE_READY"
STEP_ERROR = 125


def require_wired_route(host: str, interface: str) -> None:
    route = subprocess.run(["route", "-n", "get", host], text=True, capture_output=True, check=True)
    actual = next(
        (
            line.partition(":")[2].strip()
            for line in route.stdout.splitlines()
            if line.lstrip().startswith("interface:")
        ),
        None,
    )
    if actual != interface:
        raise RuntimeError(f"wired route required: expected {interface}, got {actual or 'none'}")
    print(f"[bench] verified wired route: {actual}", file=sys.stderr, flush=True)


def run_local_command(cmd: list[str], storage: subprocess.Popen[str]) -> int:
    """Stop the timed command if its storage lease disappears before it finishes."""
    assert storage.stdin is not None
    if storage.poll() is not None:
        raise RuntimeError("storage lease was lost before the local command")
    with subprocess.Popen(cmd, start_new_session=True) as local:
        finished = threading.Event()

        def stop_if_lease_ends() -> None:
            storage.wait()
            if not finished.is_set():
                with suppress(ProcessLookupError):
                    os.killpg(local.pid, signal.SIGKILL)

        monitor = threading.Thread(target=stop_if_lease_ends, daemon=True)
        monitor.start()
        try:
            code = local.wait()
        finally:
            finished.set()
            if local.poll() is None:
                with suppress(ProcessLookupError):
                    os.killpg(local.pid, signal.SIGKILL)
        if storage.poll() is not None:
            raise RuntimeError("storage lease was lost during the local command")
        storage.stdin.write("finish\n")
        storage.stdin.flush()
        monitor.join()
        if storage.returncode != 0:
            raise RuntimeError("storage lease did not finish cleanly")
        return code


def run_step(host: str, interface: str, label: str, cmd: list[str], *, remote: bool) -> int:
    if not os.environ.get("COMPUTE_LEASE_CORES"):
        raise RuntimeError("run this step under a local agent-coord lease")
    launch = shlex.join(cmd) if remote else 'read -r done && [ "$done" = finish ]'
    script = (
        'export GOMAXPROCS="$COMPUTE_LEASE_CORES" RAYON_NUM_THREADS="$COMPUTE_LEASE_CORES"; '
        f"printf '%s\\n' {READY}; read -r go && [ \"$go\" = start ] && {{ {launch}; }}"
    )
    lease = [
        "run",
        "--label",
        label,
        "--cores",
        "4",
        "--mem",
        os.environ.get("BENCH_STORAGE_MEM", "4G"),
        "--headroom",
        "2",
        "--exclusive-lock",
        "bench",
        "--expect",
        "5h",
        "--",
        "bash",
        "-c",
        script,
    ]
    require_wired_route(host, interface)
    remote_lease = '"$HOME/.local/bin/agent-coord" ' + shlex.join(lease)
    with subprocess.Popen(
        ["ssh", *SSH_OPTIONS, host, remote_lease],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as storage:
        assert storage.stdin is not None
        assert storage.stdout is not None
        try:
            for line in storage.stdout:
                if line.rstrip("\n") == READY:
                    break
                print(line, end="", flush=True)
            else:
                raise RuntimeError(f"storage lease ended before readiness (exit {storage.wait()})")
            require_wired_route(host, interface)
            storage.stdin.write("start\n")
            storage.stdin.flush()
            if remote:
                for line in storage.stdout:
                    print(line, end="", flush=True)
                code = storage.wait()
            else:
                code = run_local_command(cmd, storage)
            require_wired_route(host, interface)
            return code if code >= 0 else 128 - code
        finally:
            # EOF aborts the remote shell if we rejected the route before sending start.
            storage.stdin.close()


def stop_on_sigterm(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def main() -> int:
    signal.signal(signal.SIGTERM, stop_on_sigterm)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remote", action="store_true", help="execute inside the storage lease")
    parser.add_argument("label")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    host = os.environ.get("BENCH_HOST")
    interface = os.environ.get("BENCH_WIRED_INTERFACE")
    if not host or not interface or not args.command:
        parser.error("BENCH_HOST, BENCH_WIRED_INTERFACE and a command are required")
    try:
        return run_step(host, interface, args.label, args.command, remote=args.remote)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"[bench] {exc}", file=sys.stderr)
        return STEP_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
