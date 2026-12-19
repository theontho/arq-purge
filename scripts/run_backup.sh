#!/bin/sh
# Start one backup of the test plan and wait (bounded, <2 min) for that activity to finish.
set -eu
PLAN=${1:?usage: run_backup.sh PLAN_UUID}
ARQC=/Applications/Arq.app/Contents/Resources/arqc
start=$(date +%s)
$ARQC startBackupPlan "$PLAN" >/dev/null
for i in $(seq 1 110); do
  sleep 1
  if $ARQC latestBackupActivityJSON "$PLAN" 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
if (d.get("createdTime") or 0) >= int(sys.argv[1]) - 1 and d.get("finishedTime"):
    print({k: d.get(k) for k in ("errorCount", "aborted", "abortReason")}); sys.exit(0)
sys.exit(1)' "$start"; then
    $ARQC latestBackupActivityLog "$PLAN" | grep -E "Error|error|validat|Validat|Total uploaded|stored size after" | head -12
    exit 0
  fi
done
echo "backup still running after 110s"; exit 124
