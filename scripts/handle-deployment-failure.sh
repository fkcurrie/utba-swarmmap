#!/bin/bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)

set -euo pipefail

SERVICE="$1"
FRONTEND_SERVICE="$2"
REGION="$3"
DEPLOYED_URL="$4"
SHA="$5"

echo "Deployment validation failed for ${SERVICE} at ${DEPLOYED_URL}"
echo "Initiating rollback..."

rollback_service() {
  local svc="$1"
  local prev_rev
  echo "Rolling back service: ${svc}..."
  prev_rev=$(gcloud run revisions list \
    --service="${svc}" \
    --region="${REGION}" \
    --filter="status.conditions.type=Ready AND status.conditions.status=True" \
    --sort-by="~metadata.creationTimestamp" \
    --limit=2 \
    --format="value(metadata.name)" 2>/dev/null | sed -n '2p' || true)
  if [ -z "${prev_rev}" ]; then
    echo "No previous ready revision found for ${svc}; skipping rollback."
    return 0
  fi
  echo "Shifting 100% traffic on ${svc} to ${prev_rev}..."
  gcloud run services update-traffic "${svc}" \
    --region="${REGION}" \
    --to-revisions="${prev_rev}=100" \
    --quiet || echo "Rollback traffic update failed for ${svc}"
}

rollback_service "${SERVICE}"
rollback_service "${FRONTEND_SERVICE}"

echo "Rollback step complete."

# Create GitHub Issue
echo "Creating GitHub Issue..."

ISSUE_TITLE="Deployment Validation Failed: ${SHA}"
ISSUE_BODY="## Deployment Validation Failed

The post-deployment validation for the latest release (commit ${SHA}) failed.
Automatic rollback shifted traffic back to the previous ready Cloud Run revision (where available).

**Service:** ${SERVICE}
**Region:** ${REGION}
**URL Checked:** ${DEPLOYED_URL}

### Failure Details
Please check the [GitHub Actions run logs](https://github.com/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}) for details on the failed Playwright tests and to view screenshots of the failure."

gh issue create \
  --title "${ISSUE_TITLE}" \
  --body "${ISSUE_BODY}" \
  --label "bug"

echo "GitHub Issue created."
