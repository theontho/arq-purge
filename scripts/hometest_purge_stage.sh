#!/bin/bash
# Unattended stage 2: after the 3 Arq backups, purge the home test set on the storage host and check ground truth.
# Needs REMOTE (ssh host holding the SFTP storage), STORAGE_ROOT (its path to the Arq storage location),
# OUTPUT_ROOT (new directory for the purged copy) and PLAN_UUID.
set -u
cd "$(dirname "$0")/.."
R=.runs; UUID=${PLAN_UUID:?}; REMOTE=${REMOTE:?}; STORAGE_ROOT=${STORAGE_ROOT:?}; OUTPUT_ROOT=${OUTPUT_ROOT:?}
log() { echo "$(date '+%m-%d %H:%M:%S') $*" >> $R/hometest-pipeline.log; }
until [ -f $R/hometest-backups.DONE ]; do
  pgrep -f hometest_pipeline.sh > /dev/null || { log "purge stage: backup pipeline ended without DONE"; exit 1; }
  sleep 60
done
rsync -a --delete --exclude .venv --exclude .runs --exclude __pycache__ --exclude .mypy_cache --exclude .pytest_cache --exclude .ruff_cache --exclude .bigtest-manifests --exclude .gdtest-manifests ./ $REMOTE:src/arq-purge/ || { log "rsync failed"; exit 1; }
log "purge stage: deployed; starting purge on $REMOTE"
ssh $REMOTE "cd ~/src/arq-purge && ~/.local/bin/uv sync -q && O=~/home-results && rm -rf \$O && mkdir -p \$O && PW=~/.config/arq-purge-test/password &&
  ~/.local/bin/uv run python scripts/measure.py ~/.local/bin/uv run arq-purge rewrite --source-root $STORAGE_ROOT --plan-uuid $UUID \
    --rules-file rules/hometest-rules.txt --no-default-protect --protect-file rules/hometest-protected.txt --apply \
    --output-root $OUTPUT_ROOT --removed-report \$O/removed.jsonl --manifest-out \$O/manifest.json \
    --password-stdin < \$PW > \$O/apply.log 2>&1; echo \"apply exit \$?\" >> \$O/apply.log
  ~/.local/bin/uv run python scripts/check_generations.py $OUTPUT_ROOT $UUID .hometest-manifests rules/hometest-rules.txt purged $STORAGE_ROOT < \$PW > \$O/ground-truth.log 2>&1; echo \"ground-truth exit \$?\" >> \$O/ground-truth.log"
ssh $REMOTE 'grep -E "measure|Storage|Removal roots|Verification|exit|Authorized|Bypassed|Error" ~/home-results/apply.log | tail -8; grep -E "snapshot|exit" ~/home-results/ground-truth.log' >> $R/hometest-pipeline.log 2>&1
log "purge stage finished"
touch $R/hometest-purge.DONE
