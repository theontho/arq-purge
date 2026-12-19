#!/bin/bash
# Prepare one dataset (extract generations from its Arq test set, translate rules) and
# benchmark every tool on it. usage: run_dataset.sh DATASET ARQ_ROOT PLAN_UUID MANIFEST_DIR [TOOLS...]
set -u
cd "$(dirname "$0")/.."
D=$1; ARQ_ROOT=$2; PLAN=$3; MAN=$4; shift 4; TOOLS=${*:-restic rustic borg kopia}
HOST=${BENCH_HOST:?BENCH_HOST is required}; RB=${BENCH_REMOTE_BASE:?BENCH_REMOTE_BASE is required}
BASE=${BENCH_BASE:-$HOME/arq-purge-bench}
log() { echo "$(date '+%m-%d %H:%M:%S') $*" | tee -a bench/run.log; }
if [ ! -f $BASE/$D/extract/plan.json ]; then
  log "$D: extracting generations from $ARQ_ROOT"
  ssh $HOST "cd ~/src/arq-purge && rm -rf $RB/$D-extract && mkdir -p $RB/$D-extract && ~/.local/bin/uv run python scripts/measure.py ~/.local/bin/uv run python scripts/extract_generations.py $ARQ_ROOT $PLAN $MAN $RB/$D-extract < ~/.config/arq-purge-test/password" 2>&1 | tail -8 | tee -a bench/run.log
  ssh $HOST "test -f $RB/$D-extract/plan.json" || { log "$D: extraction failed; not benchmarking"; exit 1; }
  rsync -a $HOST:$RB/$D-extract/ $BASE/$D/extract/ || { log "copy failed"; exit 1; }
fi
python3 bench/translate_rules.py rules/purge-rules.txt $BASE/$D/mac $BASE/$D/rules | tee -a bench/run.log
for t in $TOOLS; do
  log "$D: $t start"
  python3 bench/bench.py $t $D >> bench/run.log 2>&1 && log "$D: $t done" || log "$D: $t FAILED"
done
