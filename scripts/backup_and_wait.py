#!/usr/bin/env python3
"""Start one Arq backup through the agent API and write a result file when it finishes.

Meant to run detached (nohup); the caller blocks with `agent-wait file RESULT`.
"""
from __future__ import annotations
import json, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from arqagent_api import call

plan_id, plan_uuid, result = int(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
validate = len(sys.argv) > 4 and sys.argv[4] == "validate"
ARQC = "/Applications/Arq.app/Contents/Resources/arqc"
started = int(time.time())
call("/api/v1/backups/start", {"backupPlanId": plan_id, "validate": validate,
                               "applyRetentionRulesOnly": False, "cleanupOnly": False})
deadline = started + 24 * 3600
while time.time() < deadline:
    time.sleep(10)
    # Track by plan database id: an adopted plan reuses the UUID of an older, detached plan.
    mine = [a for a in (call("/api/v1/activities/all?limit=50") or [])
            if a.get("backupPlanDbId") == plan_id and (a.get("createdTime") or 0) >= started - 1]
    activity = mine[0] if mine else {}
    if activity.get("finishedTime"):
        log_path = activity.get("activityLogPath") or ""
        log = Path(log_path).read_text(errors="replace") if log_path else ""
        tmp = result.with_suffix(".tmp")
        tmp.write_text(json.dumps({"errorCount": activity.get("errorCount"), "aborted": activity.get("aborted"),
            "abortReason": activity.get("abortReason"), "seconds": int(time.time()) - started,
            "logTail": log.splitlines()[-25:]}, indent=1))
        tmp.rename(result)
        sys.exit(0)
result.write_text(json.dumps({"timeout": True}))
