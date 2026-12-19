#!/usr/bin/env python3
"""Create (or reuse) a manual, keep-everything, no-exclusion Arq test plan via the agent API."""
from __future__ import annotations
import argparse, copy, json, sys, uuid
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from arqagent_api import call

parser = argparse.ArgumentParser()
parser.add_argument("--name", required=True)
parser.add_argument("--storage-location-id", type=int, required=True)
parser.add_argument("--folder", action="append", required=True, help="local path to back up")
parser.add_argument("--template-plan-uuid", required=True, help="existing plan whose settings are copied")
args = parser.parse_args()
plans = call("/api/v1/backups/all")
existing = [p for p in plans if p["name"] == args.name]
if existing:
    p = existing[0]
else:
    template = next(p for p in plans if p["planUUID"] == args.template_plan_uuid)
    plan = copy.deepcopy(template)
    for key in ("id", "lastBackedUp", "totalStoredBytes", "totalStoredBytesDate", "creationTime", "updateTime", "budgetGB"):
        plan.pop(key, None)
    folders = {}
    for local in args.folder:
        fid = str(uuid.uuid4()).upper()
        folders[fid] = {"allDrives": False, "backupFolderUUID": fid, "blobStorageClass": "STANDARD",
            "diskIdentifier": "ROOT", "excludedDrives": [], "ignoredRelativePaths": [], "localMountPoint": "/",
            "localPath": local, "name": Path(local).name, "regexExcludes": [], "relativePath": local,
            "skipDuringBackup": False, "skipIfNotMounted": False, "skipTMExcludes": True,
            "useDiskIdentifier": False, "wildcardExcludes": []}
    plan.update({"name": args.name, "planUUID": str(uuid.uuid4()).upper(), "storageLocationId": args.storage_location_id,
        "active": True, "hasBeenRun": False, "backupSetIsInitialized": False, "retainAll": True,
        "notifyOnError": False, "notifyOnSuccess": False, "noBackupsAlertDays": 0, "excludedWiFiNetworkNames": [],
        "scheduleJSON": {**template["scheduleJSON"], "type": "Manual", "backUpAndValidate": True},
        "backupFolderPlansByUUID": folders})
    password = (Path.home() / ".config/arq-purge-test/password").read_text()
    call("/api/v1/backups", {**plan, "encryptionPassword": password, "blobStorageClass": "STANDARD"}, method="PUT")
    p = next(x for x in call("/api/v1/backups/all") if x["name"] == args.name)
print(json.dumps({"id": p["id"], "planUUID": p["planUUID"], "storageLocationId": p["storageLocationId"],
                  "folders": {k: v["localPath"] for k, v in p["backupFolderPlansByUUID"].items()}}))
