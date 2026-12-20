#!/usr/bin/env python3
"""Benchmark one backup tool on one 3-generation dataset (see bench/RESULTS.md).

Backups run on the source Mac into an SFTP repository on the storage host (the path Arq
uses); the retroactive purge, check and listing run on the storage host against the local
repository (where arq-purge runs). Appends JSON lines to bench/results.jsonl.

Set BENCH_HOST and BENCH_REMOTE_BASE before running. Use --backup-only to
keep the fresh snapshots for a separate --purge-only run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = Path(os.environ.get("BENCH_BASE", str(Path.home() / "arq-purge-bench")))
REMOTE_HOME = Path("/home/mac")
PASSWORD_FILE = Path(".config/arq-purge-test/password")
REMOTE_BIN = REMOTE_HOME / ".local/bin"


def run(cmd: str, label: str, *, host: str | None = None,
        check: bool = True) -> tuple[float, int, int, str]:
    """Run under measure.py; return wall seconds, peak RSS MB, exit code and output tail."""
    root = REMOTE_HOME / "src/arq-purge" if host else REPO_ROOT
    wrapped = ["python3", str(root / "scripts/measure.py"), "bash", "-c", cmd]
    if os.environ.get("BENCH_WIRED_INTERFACE"):
        full = [sys.executable, str(REPO_ROOT / "bench/run_step.py")]
        if host:
            full.append("--remote")
        full += [label, *wrapped]
    else:
        full = ["ssh", host, shlex.join(wrapped)] if host else wrapped
    proc = subprocess.run(full, capture_output=True, text=True, check=False)
    out = proc.stdout + proc.stderr
    for line in out.splitlines():
        if line.startswith("[bench] verified wired route:"):
            print(f"{label}: {line}", flush=True)
    m = re.search(r"\[measure\] exit=(-?\d+) wall=([\d.]+)s peak_rss=(\d+)MB", out)
    if not m:
        raise SystemExit(f"no measurement for {label}:\n{out[-2000:]}")
    code = int(m.group(1))
    if proc.returncode != code % 256 or proc.returncode == 125 or (check and code != 0):
        raise SystemExit(f"failed ({proc.returncode}): {label}\n{out[-3000:]}")
    return float(m.group(2)), int(m.group(3)), code, out[-1500:]


def remote_size(host: str, path: str) -> int:
    out = subprocess.run(["ssh", host, f"du -sb {shlex.quote(path)}"], capture_output=True,
                         text=True, check=True).stdout
    return int(out.split()[0])


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark a three-generation backup or purge only.")
    parser.add_argument("tool", choices=("restic", "rustic", "borg", "kopia"))
    parser.add_argument("dataset")
    phase = parser.add_mutually_exclusive_group()
    phase.add_argument("--backup-only", action="store_true", help="create a repository and back up three generations")
    phase.add_argument("--purge-only", action="store_true", help="purge and check an existing repository")
    args = parser.parse_args()
    host = os.environ.get("BENCH_HOST")
    remote_base = os.environ.get("BENCH_REMOTE_BASE")
    if not host or not remote_base:
        parser.error("BENCH_HOST and BENCH_REMOTE_BASE are required")
    if not Path(remote_base).is_absolute():
        parser.error("BENCH_REMOTE_BASE must be an absolute path")

    tool, dataset = args.tool, args.dataset
    if not dataset or Path(dataset).name != dataset or dataset in (".", ".."):
        parser.error("dataset must be a single directory name")
    tree = BASE / dataset / "mac"
    extract = BASE / dataset / "extract"
    rules = BASE / dataset / "rules"
    remote_dataset = Path(remote_base) / dataset
    repo = str(remote_dataset / tool)
    results = REPO_ROOT / "bench/results.jsonl"
    pw = Path.home() / PASSWORD_FILE
    remote_pw = REMOTE_HOME / PASSWORD_FILE
    quote = shlex.quote
    qrepo = quote(repo)
    qrules = quote(f"{repo}.rules")

    def record(op: str, gen: int | None, wall: float, rss: int, **extra: object) -> None:
        row = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "tool": tool, "dataset": dataset,
               "op": op, "gen": gen, "wall_s": round(wall, 1), "peak_rss_mb": rss, **extra}
        if interface := os.environ.get("BENCH_WIRED_INTERFACE"):
            row["wired_interface"] = interface
        with results.open("a") as f:
            f.write(json.dumps(row) + "\n")
        print(json.dumps(row), flush=True)

    profiles = Path(os.environ.get("BENCH_PROFILES", str(BASE / "profiles")))
    local_state = profiles / f"{dataset}-{tool}"
    remote_state = f"{repo}.state"
    remote_tool = REMOTE_BIN / tool
    borg_relocated = "BORG_RELOCATED_REPO_ACCESS_IS_OK=yes"
    kopia_options = "KOPIA_CHECK_FOR_UPDATES=false KOPIA_PERSIST_CREDENTIALS_ON_CONNECT=false"
    env_local = {
        "restic": (f"export RESTIC_PASSWORD_FILE={quote(str(pw))} "
                   f"RESTIC_CACHE_DIR={quote(str(local_state))}; R={quote(f'sftp:{host}:{repo}')};"),
        "rustic": f"export RUSTIC_CACHE_DIR={quote(str(local_state))}; P={quote(str(local_state))};",
        "borg": (f"export BORG_PASSCOMMAND={quote(shlex.join(['cat', str(pw)]))} "
                 f"BORG_REMOTE_PATH={REMOTE_BIN}/borg BORG_BASE_DIR={quote(str(local_state))} "
                 f"{borg_relocated}; R={quote(f'ssh://mac@{host}{repo}')};"),
        "kopia": (f'export KOPIA_PASSWORD="$(cat {quote(str(pw))})" {kopia_options} '
                  f"KOPIA_CONFIG_PATH={quote(f'{local_state}.config')} "
                  f"KOPIA_LOG_DIR={quote(f'{local_state}/logs')} "
                  f"KOPIA_CACHE_DIRECTORY={quote(f'{local_state}/cache')};"),
    }[tool]
    env_remote = {
        "restic": (f"export RESTIC_PASSWORD_FILE={remote_pw} RESTIC_REPOSITORY={qrepo} "
                   f"RESTIC_CACHE_DIR={quote(remote_state)};"),
        "rustic": (f"export RUSTIC_PASSWORD_FILE={remote_pw} RUSTIC_REPOSITORY={qrepo} "
                   f"RUSTIC_CACHE_DIR={quote(remote_state)};"),
        "borg": (f"export BORG_PASSCOMMAND='cat {remote_pw}' "
                 f"BORG_BASE_DIR={quote(remote_state)} {borg_relocated};"),
        "kopia": (f'export KOPIA_PASSWORD="$(cat {remote_pw})" {kopia_options} '
                  f"KOPIA_CONFIG_PATH={quote(f'{repo}.config')} "
                  f"KOPIA_LOG_DIR={quote(f'{remote_state}/logs')} "
                  f"KOPIA_CACHE_DIRECTORY={quote(f'{remote_state}/cache')};"),
    }[tool]
    init = {
        "restic": 'restic -r "$R" init -q',
        "rustic": 'rustic -P "$P" init',
        "borg": 'borg init -e repokey-blake2 "$R"',
        "kopia": (f"kopia repository create sftp --path={qrepo} --host={quote(host)} "
                  "--username=mac --external --ssh-command=ssh && "
                  "kopia policy set --global --compression zstd-fastest"),
    }[tool]
    qtree = quote(str(tree))
    backup = {
        "restic": f'restic -r "$R" backup -q --host bench {qtree}',
        "rustic": f'rustic -P "$P" backup --host bench {qtree}',
        "borg": f'borg create "$R::gen$GEN" {qtree}',
        "kopia": f"kopia snapshot create {qtree}",
    }[tool]
    purge = {
        "restic": f"{remote_tool} rewrite --exclude-file {qrules} --forget && {remote_tool} prune",
        "rustic": (f"{remote_tool} rewrite --all-trees --forget --glob-file {qrules} && "
                   f"{remote_tool} prune --instant-delete"),
        "borg": (f"{remote_tool} recreate --patterns-from {qrules} {qrepo} && "
                 f"{remote_tool} compact {qrepo}"),
        "kopia": (f"{remote_tool} maintenance set --owner=me && "
                  f"{remote_tool} snapshot fix remove-files $(sed 's/^/--filename=/' {qrules} | tr '\\n' ' ') "
                  f"--commit && {remote_tool} maintenance run --full --safety=none"),
    }[tool]
    check = {
        "restic": f"{remote_tool} check",
        "rustic": f"{remote_tool} check",
        "borg": f"{remote_tool} check {qrepo}",
        "kopia": f"{remote_tool} snapshot verify",
    }[tool]
    rules_file = {"restic": "restic-excludes.txt", "rustic": "rustic-globs.txt",
                  "borg": "borg-patterns.txt", "kopia": "kopia-filenames.txt"}[tool]

    if args.purge_only:
        subprocess.run(["ssh", host, f"test -d {qrepo}"], check=True)
    else:
        targets = [str(remote_dataset)]
        if tool in ("rustic", "kopia"):
            targets.append(repo)
        subprocess.run(["ssh", host, shlex.join(["mkdir", "-p", *targets])], check=True)
        profiles.mkdir(parents=True, exist_ok=True)
        if tool == "rustic":
            Path(f"{local_state}.toml").write_text(
                '[repository]\nrepository = "opendal:sftp"\n'
                f'password-file = "{pw}"\n[repository.options]\n'
                f'endpoint = "ssh://mac@{host}:22"\nroot = "{repo}"\n'
                f'key = "{Path.home()}/.ssh/id_rsa"\nknown_hosts_strategy = "accept"\n'
            )
    label = f"bench {dataset} {tool}"
    if not args.purge_only:
        for gen in (1, 2, 3):
            run(shlex.join(["python3", str(REPO_ROOT / "scripts/patch_tree.py"),
                            str(tree), str(extract), str(gen)]), f"{label} patch gen{gen}")
            if gen == 1:
                run(env_local + init, f"{label} init")
            wall, rss, _, _ = run(env_local + f"GEN={gen}; " + backup, f"{label} backup gen{gen}")
            record("backup", gen, wall, rss, repo_bytes=remote_size(host, repo))
    if args.backup_only:
        return 0
    subprocess.run(["scp", "-q", str(rules / rules_file), f"{host}:{repo}.rules"], check=True)
    if tool == "kopia":
        run(env_remote + f"{remote_tool} repository connect filesystem --path={qrepo}",
            f"{label} connect", host=host)
    before = remote_size(host, repo)
    wall, rss, _, _ = run(env_remote + purge, f"{label} purge", host=host)
    record("purge", None, wall, rss, repo_bytes_before=before, repo_bytes_after=remote_size(host, repo))
    wall, rss, code, tail = run(env_remote + check, f"{label} check", host=host, check=False)
    record("check", None, wall, rss, exit_code=code, tail=tail[-300:])
    return int(code != 0)


if __name__ == "__main__":
    raise SystemExit(main())
