#!/usr/bin/env bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)
# Provision multi-region SwarmMap GCP projects (DRY-RUN by default).
# Usage:
#   ./scripts/provision-gcp.sh --billing-account 0126A8-2CBA43-FF9BAD
#   ./scripts/provision-gcp.sh --billing-account 0126A8-2CBA43-FF9BAD --execute

set -euo pipefail

BILLING_ACCOUNT=""
EXECUTE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --billing-account)
      BILLING_ACCOUNT="$2"
      shift 2
      ;;
    --execute)
      EXECUTE=true
      shift
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$BILLING_ACCOUNT" ]]; then
  echo "Error: --billing-account <ACCOUNT_ID> is required" >&2
  exit 2
fi

run() {
  if [[ "$EXECUTE" == "true" ]]; then
    echo "+ $*"
    "$@"
  else
    echo "[dry-run] $*"
  fi
}

PROJECTS=(
  "swarmmap-staging:us-central1:nam5"
  "swarmmap-core:us-central1:nam5"
  "swarmmap-nam:northamerica-northeast2:northamerica-northeast2"
  "swarmmap-eur:europe-west1:eur3"
  "swarmmap-apj:asia-southeast1:asia-southeast1"
)

for entry in "${PROJECTS[@]}"; do
  IFS=':' read -r PROJECT_ID RUN_REGION FS_LOCATION <<< "$entry"
  echo "=== $PROJECT_ID (Cloud Run: $RUN_REGION, Firestore: $FS_LOCATION) ==="
  run gcloud projects create "$PROJECT_ID" --quiet
  run gcloud billing projects link "$PROJECT_ID" --billing-account="$BILLING_ACCOUNT" --quiet
  run gcloud services enable \
    run.googleapis.com \
    firestore.googleapis.com \
    storage.googleapis.com \
    artifactregistry.googleapis.com \
    secretmanager.googleapis.com \
    --project="$PROJECT_ID" --quiet
  run gcloud firestore databases create \
    --database="(default)" \
    --location="$FS_LOCATION" \
    --type=firestore-native \
    --project="$PROJECT_ID" --quiet
  run gcloud storage buckets create "gs://${PROJECT_ID}-media" \
    --location="$RUN_REGION" \
    --uniform-bucket-level-access \
    --project="$PROJECT_ID" --quiet
  run gcloud artifacts repositories create swarmmap-repo \
    --repository-format=docker \
    --location="$RUN_REGION" \
    --project="$PROJECT_ID" --quiet
done

echo ""
echo "After provisioning and deploying:"
echo "  1. Grant Cloud Run runtime SAs roles/aiplatform.user on gca-gke-2025 (for gemini-4-neon)."
echo "  2. Configure \$5 / \$20 / \$50 billing budget alerts in Cloud Billing."
echo "  3. Run: GCP_PROJECT_ID=swarmmap-core ./backend seed-test-orgs"
echo "     Seeds: toronto-test-club (nam), london-test-club (eur), sydney-test-club (apj)."
