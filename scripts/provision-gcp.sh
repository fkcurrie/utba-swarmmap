#!/usr/bin/env bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)
# Provision multi-region SwarmMap GCP projects (DRY-RUN by default, idempotent).
# Usage:
#   ./scripts/provision-gcp.sh --billing-account 014D7E-17C88B-E2E86A
#   ./scripts/provision-gcp.sh --billing-account 014D7E-17C88B-E2E86A --execute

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

run_retry() {
  local attempts=6
  local delay=10
  if [[ "$EXECUTE" != "true" ]]; then
    echo "[dry-run] $*"
    return 0
  fi
  for ((i = 1; i <= attempts; i++)); do
    echo "+ $* (attempt ${i}/${attempts})"
    if "$@"; then
      return 0
    fi
    if ((i < attempts)); then
      echo "  Retrying in ${delay}s for API propagation..."
      sleep "$delay"
    fi
  done
  return 1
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

  if [[ "$EXECUTE" == "true" ]] && gcloud projects describe "$PROJECT_ID" --format="value(projectId)" --quiet >/dev/null 2>&1; then
    echo "  Project $PROJECT_ID already exists; skipping create"
  else
    run gcloud projects create "$PROJECT_ID" --quiet
  fi

  if [[ "$EXECUTE" == "true" ]]; then
    BILLING_ENABLED=$(gcloud billing projects describe "$PROJECT_ID" --format="value(billingEnabled)" --quiet 2>/dev/null || true)
  else
    BILLING_ENABLED=""
  fi
  if [[ "${BILLING_ENABLED,,}" == "true" ]]; then
    echo "  Billing already enabled on $PROJECT_ID; skipping link"
  else
    run gcloud billing projects link "$PROJECT_ID" --billing-account="$BILLING_ACCOUNT" --quiet
  fi

  run gcloud services enable \
    run.googleapis.com \
    firestore.googleapis.com \
    storage.googleapis.com \
    artifactregistry.googleapis.com \
    secretmanager.googleapis.com \
    --project="$PROJECT_ID" --quiet

  if [[ "$EXECUTE" == "true" ]] && gcloud firestore databases describe --database="(default)" --project="$PROJECT_ID" --quiet >/dev/null 2>&1; then
    echo "  Firestore (default) already exists in $PROJECT_ID; skipping create"
  else
    run_retry gcloud firestore databases create \
      --database="(default)" \
      --location="$FS_LOCATION" \
      --type=firestore-native \
      --project="$PROJECT_ID" --quiet
  fi

  if [[ "$EXECUTE" == "true" ]] && gcloud storage buckets describe "gs://${PROJECT_ID}-media" --project="$PROJECT_ID" --quiet >/dev/null 2>&1; then
    echo "  Bucket gs://${PROJECT_ID}-media already exists; skipping create"
  else
    run_retry gcloud storage buckets create "gs://${PROJECT_ID}-media" \
      --location="$RUN_REGION" \
      --uniform-bucket-level-access \
      --project="$PROJECT_ID" --quiet
  fi

  if [[ "$EXECUTE" == "true" ]] && gcloud artifacts repositories describe swarmmap-repo --location="$RUN_REGION" --project="$PROJECT_ID" --quiet >/dev/null 2>&1; then
    echo "  Artifact Registry swarmmap-repo already exists in $PROJECT_ID; skipping create"
  else
    run_retry gcloud artifacts repositories create swarmmap-repo \
      --repository-format=docker \
      --location="$RUN_REGION" \
      --project="$PROJECT_ID" --quiet
  fi
done

echo ""
echo "After provisioning and deploying:"
echo "  1. Grant Cloud Run runtime SAs roles/aiplatform.user on gca-gke-2025 (for gemini-4-neon)."
echo "  2. Configure \$5 / \$20 / \$50 billing budget alerts in Cloud Billing."
echo "  3. Run: GCP_PROJECT_ID=swarmmap-core ./backend seed-test-orgs"
echo "     Seeds: toronto-test-club (nam), london-test-club (eur), sydney-test-club (apj)."
