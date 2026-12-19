#!/bin/bash
# Unattended: wait for gen1 clone+manifest, then Arq backup gen1, mutate gen2, backup, gen3, backup.
set -u
cd "$(dirname "$0")/.."
ID=${PLAN_ID:?set PLAN_ID (Arq plan database id)}; UUID=${PLAN_UUID:?set PLAN_UUID}
R=.runs; ROOT=${HOMETEST_ROOT:-$HOME/arq-purge-hometest}; M=.hometest-manifests
mkdir -p $R
log() { echo "$(date '+%m-%d %H:%M:%S') $*" >> $R/hometest-pipeline.log; }
until grep -q '^exit ' $R/hometest-gen1.log 2>/dev/null; do sleep 30; done
grep -q '^exit 0' $R/hometest-gen1.log || { log "gen1 clone failed"; exit 1; }
log "gen1 clone done: $(grep -E 'generation|scrubbed|measure' $R/hometest-gen1.log | tr '\n' ' ')"
clean() {  # 0 errors, or only Arq's known SFTP rename race (the file is simply not recorded)
  python3 - "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
log = d.get("log") or "\n".join(d.get("logTail") or [])
errors = [l for l in log.splitlines() if " Error: " in l]
races = [l for l in errors if "sftp rename(" in l]
ok = not d.get("aborted") and d.get("errorCount") == len(races) == len(errors)
print(f"errors={d.get('errorCount')} sftp-rename-races={len(races)} aborted={d.get('aborted')} seconds={d.get('seconds')}")
sys.exit(0 if ok else 1)
PY
}
for g in 1 2 3; do
  if [ -f $R/home-backup$g.json ] && clean $R/home-backup$g.json > /dev/null; then
    log "gen$g backup already done: $(clean $R/home-backup$g.json)"; continue
  fi
  if [ $g -gt 1 ] && [ ! -f $M/gen$g.json ]; then
    uv run python scripts/hometest.py --root $ROOT --gen $g --manifests $M >> $R/hometest-gen$g.log 2>&1 || { log "gen$g mutate failed"; exit 1; }
    log "gen$g mutated: $(tail -1 $R/hometest-gen$g.log)"
  fi
  rm -f $R/home-backup$g.json
  uv run python scripts/backup_and_wait.py $ID $UUID $R/home-backup$g.json > $R/home-backup$g.out 2>&1
  if summary=$(clean $R/home-backup$g.json 2>&1); then log "gen$g backup ok: $summary"
  else log "stopping: gen$g backup not clean: $summary"; exit 1; fi
done
log "all 3 generations backed up"
touch $R/hometest-backups.DONE
