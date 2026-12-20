#!/bin/bash
# Prepare extracted generations and translated rules; optionally run the benchmarks.
# Usage: run_dataset.sh [--prepare-only] DATASET ARQ_ROOT PLAN_UUID MANIFEST_DIR [TOOLS...]
set -euo pipefail
cd "$(dirname "$0")/.."
prepare_only=false
if [ "${1:-}" = --prepare-only ]; then
  prepare_only=true
  shift
fi
D=$1; ARQ_ROOT=$2; PLAN=$3; MAN=$4; shift 4
case "$D" in ''|.|..|*/*) echo 'Invalid dataset name' >&2; exit 2;; esac
HOST=${BENCH_HOST:?BENCH_HOST is required}; RB=${BENCH_REMOTE_BASE:?BENCH_REMOTE_BASE is required}
case "$RB" in /*) ;; *) echo 'BENCH_REMOTE_BASE must be absolute' >&2; exit 2;; esac
BASE=${BENCH_BASE:-$HOME/arq-purge-bench}
log() { echo "$(date '+%m-%d %H:%M:%S') $*" | tee -a bench/run.log; }
if [ ! -f "$BASE/$D/extract/plan.json" ]; then
  log "$D: extracting generations"
  printf -v remote_extract '%q' "$RB/$D-extract"
  printf -v extract_log '%q' "$RB/$D-extract/extract.log"
  printf -v args '%q ' "$ARQ_ROOT" "$PLAN" "$MAN" "$RB/$D-extract"
  cmd="cd ~/src/arq-purge && rm -rf -- $remote_extract && mkdir -p -- $remote_extract || exit
    status=0
    python3 scripts/measure.py .venv/bin/python scripts/extract_generations.py $args < ~/.config/arq-purge-test/password > $extract_log 2>&1 || status=\$?
    tail -n 8 $extract_log
    exit \$status"
  if [ -n "${BENCH_WIRED_INTERFACE:-}" ]; then
    python3 bench/run_step.py --remote "bench $D extract" bash -c "$cmd" 2>&1 | tee -a bench/run.log
  else
    ssh "$HOST" "$cmd" 2>&1 | tee -a bench/run.log
  fi
  local_extract="$BASE/$D/extract"
  mkdir -p "$local_extract.partial"
  copy=(rsync -a -S --delete "$HOST:$RB/$D-extract/" "$local_extract.partial/")
  if [ -n "${BENCH_WIRED_INTERFACE:-}" ]; then
    BENCH_STORAGE_MEM=4G python3 bench/run_step.py "bench $D extract copy" "${copy[@]}"
  else
    "${copy[@]}"
  fi
  test -f "$local_extract.partial/plan.json"
  test ! -e "$local_extract"
  mv "$local_extract.partial" "$local_extract"
fi
python3 bench/translate_rules.py rules/purge-rules.txt "$BASE/$D/mac" "$BASE/$D/rules" | tee -a bench/run.log
if $prepare_only; then
  exit 0
fi
if [ "$#" -eq 0 ]; then
  set -- restic rustic borg kopia
fi
for t in "$@"; do
  log "$D: $t start"
  python3 bench/bench.py "$t" "$D" >> bench/run.log 2>&1
  log "$D: $t done"
done
