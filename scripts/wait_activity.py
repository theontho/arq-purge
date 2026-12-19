#!/usr/bin/env python3
"""Wait (detached) for an Arq agent activity UUID to finish; write a result file."""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from arqagent_api import call
uuid, result = sys.argv[1], Path(sys.argv[2])
deadline = time.time() + 6 * 3600
while time.time() < deadline:
    for activity in call("/api/v1/activities/all?limit=50") or []:
        if activity.get("uuid") == uuid and activity.get("finishedTime"):
            log = Path(activity.get("activityLogPath", "")).read_text(errors="replace").splitlines()[-15:] if activity.get("activityLogPath") else []
            tmp = result.with_suffix(".tmp")
            tmp.write_text(json.dumps({k: activity.get(k) for k in ("message", "errorCount", "aborted", "abortReason", "countOfBytes", "countOfFiles")} | {"seconds": int(activity["finishedTime"] - activity["createdTime"]), "logTail": log}, indent=1))
            tmp.rename(result); sys.exit(0)
    time.sleep(15)
result.write_text('{"timeout": true}')
