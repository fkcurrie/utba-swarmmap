#!/usr/bin/env bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)
# Configure GCS bucket lifecycle rules for direct-to-GCS uploads (DRY-RUN by default).
#   - Deletes orphaned staging/ uploads after 1 day.
#   - Deletes final media objects after 30 days (default retentionDays).
# Usage:
#   ./scripts/configure-gcs-lifecycle.sh
#   ./scripts/configure-gcs-lifecycle.sh --execute

set -euo pipefail

EXECUTE=false
if [[ "${1:-}" == "--execute" ]]; then
  EXECUTE=true
fi

TMP_POLICY=$(mktemp)
trap 'rm -f "$TMP_POLICY"' EXIT

cat >"$TMP_POLICY" <<'JSON'
{
  "rule": [
    {
      "action": { "type": "Delete" },
      "condition": {
        "age": 1,
        "matchesPrefix": ["staging/"]
      }
    },
    {
      "action": { "type": "Delete" },
      "condition": {
        "age": 30
      }
    }
  ]
}
JSON

for PROJECT in swarmmap-staging swarmmap-core swarmmap-nam swarmmap-eur swarmmap-apj; do
  BUCKET="gs://${PROJECT}-media"
  if [[ "$EXECUTE" == "true" ]]; then
    echo "+ gcloud storage buckets update ${BUCKET} --lifecycle-file=${TMP_POLICY} --project=${PROJECT}"
    gcloud storage buckets update "$BUCKET" --lifecycle-file="$TMP_POLICY" --project="$PROJECT" --quiet
  else
    echo "[dry-run] gcloud storage buckets update ${BUCKET} --lifecycle-file=<policy> --project=${PROJECT}"
  fi
done
