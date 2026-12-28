#!/usr/bin/env bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)
# End-to-end release smoke check against a live SwarmMap URL.
# Validates health, security headers, residency API, org isolation,
# map report form markup, TrackVisit (no 5xx panic), and optional redirects.
set -euo pipefail

BASE_URL="${1:-}"
if [[ -z "$BASE_URL" ]]; then
  echo "Usage: $0 <https://target-host>" >&2
  exit 2
fi
BASE_URL="${BASE_URL%/}"

CHECK_CANONICAL_APEX="${CHECK_CANONICAL_APEX:-}"
CHECK_REGION_REDIRECTS="${CHECK_REGION_REDIRECTS:-false}"
CHECK_TEST_ORG_SEED="${CHECK_TEST_ORG_SEED:-true}"
EXPECTED_CA_HOST="${EXPECTED_CA_HOST:-https://ca.beeswarmmap.org}"
EXPECTED_BE_HOST="${EXPECTED_BE_HOST:-https://be.beeswarmmap.org}"
EXPECTED_SG_HOST="${EXPECTED_SG_HOST:-https://sg.beeswarmmap.org}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== Smoke checking ${BASE_URL} ==="

# 1. /readyz must return HTTP 200
CODE=$(curl -sS -o "$TMP_DIR/readyz.txt" -w "%{http_code}" --retry 3 --retry-delay 3 --max-time 15 "${BASE_URL}/readyz")
[[ "$CODE" == "200" ]] || fail "/readyz returned HTTP ${CODE}"
echo "PASS: /readyz -> 200"

# 2. Landing page (/) HTTP 200 + security headers + no test-club / raw GCP region leaks
CODE=$(curl -sS -D "$TMP_DIR/root.headers" -o "$TMP_DIR/root.html" -w "%{http_code}" --max-time 20 "${BASE_URL}/")
[[ "$CODE" == "200" ]] || fail "/ returned HTTP ${CODE}"
grep -qi "^content-security-policy:" "$TMP_DIR/root.headers" || fail "Missing Content-Security-Policy header on /"
grep -qi "^x-content-type-options:.*nosniff" "$TMP_DIR/root.headers" || fail "Missing X-Content-Type-Options: nosniff on /"
grep -qi "^x-frame-options:.*DENY" "$TMP_DIR/root.headers" || fail "Missing X-Frame-Options: DENY on /"
grep -q "findHubBtn" "$TMP_DIR/root.html" || fail "Landing page / missing #findHubBtn"
grep -q "Where your data lives" "$TMP_DIR/root.html" || fail "Landing page / missing 'Where your data lives' copy"
if grep -qE "toronto-test-club|london-test-club|sydney-test-club|northamerica-northeast2|europe-west1|asia-southeast1" "$TMP_DIR/root.html"; then
  fail "Landing page / leaks test-club slug or raw GCP region ID"
fi
echo "PASS: / -> 200, security headers intact, zero test/region leaks"

# 3. Map page (/map) HTTP 200 + report modal + optional reporterEmail (no required attr)
CODE=$(curl -sS -o "$TMP_DIR/map.html" -w "%{http_code}" --max-time 20 "${BASE_URL}/map")
[[ "$CODE" == "200" ]] || fail "/map returned HTTP ${CODE}"
grep -q "reportSwarmModal" "$TMP_DIR/map.html" || fail "/map missing #reportSwarmModal"
grep -q "legendTitle" "$TMP_DIR/map.html" || fail "/map missing #legendTitle"
if grep -q 'id="reporterEmail"[^>]*required' "$TMP_DIR/map.html"; then
  fail "/map marks optional reporterEmail as required"
fi
echo "PASS: /map -> 200, modal & legend present, reporterEmail optional"

# 4. Country residency registry API (/api/residency/countries)
CODE=$(curl -sS -o "$TMP_DIR/countries.json" -w "%{http_code}" --max-time 15 "${BASE_URL}/api/residency/countries")
[[ "$CODE" == "200" ]] || fail "/api/residency/countries returned HTTP ${CODE}"
python3 - "$TMP_DIR/countries.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert isinstance(data, list) and len(data) >= 20, f"expected >=20 countries, got {len(data)}"
codes = {item["countryCode"] for item in data}
for req in ("CA", "BE", "SG", "BR", "ZA", "GB", "AU"):
    assert req in codes, f"missing expected country code {req}"
PY
echo "PASS: /api/residency/countries -> 200 with full ISO registry"

# 5. Public /api/organizations must exclude IsTest clubs
CODE=$(curl -sS -o "$TMP_DIR/orgs.json" -w "%{http_code}" --max-time 15 "${BASE_URL}/api/organizations")
[[ "$CODE" == "200" ]] || fail "/api/organizations returned HTTP ${CODE}"
python3 - "$TMP_DIR/orgs.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert isinstance(data, list), "expected JSON array"
for org in data:
    assert not org.get("isTest"), f"test org leaked on public API: {org.get('slug')}"
PY
echo "PASS: /api/organizations -> 200, zero test org leaks"

# 6. /api/route_preview excludes test clubs by default, matches with ?includeTest=true
CODE=$(curl -sS -o "$TMP_DIR/rp_pub.json" -w "%{http_code}" --max-time 15 "${BASE_URL}/api/route_preview?lat=43.6532&lng=-79.3832")
[[ "$CODE" == "200" ]] || fail "/api/route_preview (default) returned HTTP ${CODE}"
python3 - "$TMP_DIR/rp_pub.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert "org-test-nam-toronto" not in data.get("matchedOrgIDs", []), f"test org leaked in route_preview: {data}"
PY
if [[ "$CHECK_TEST_ORG_SEED" == "true" ]]; then
  CODE=$(curl -sS -o "$TMP_DIR/rp_test.json" -w "%{http_code}" --max-time 15 "${BASE_URL}/api/route_preview?lat=43.6532&lng=-79.3832&includeTest=true")
  [[ "$CODE" == "200" ]] || fail "/api/route_preview?includeTest=true returned HTTP ${CODE}"
  python3 - "$TMP_DIR/rp_test.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("dataRegion") == "nam", f"expected nam region, got {data}"
assert "org-test-nam-toronto" in data.get("matchedOrgIDs", []), f"expected test org match, got {data}"
PY
  echo "PASS: /api/route_preview honours includeTest gating"
else
  echo "PASS: /api/route_preview excludes test orgs (clean DB mode)"
fi

# 7. POST /api/track_visit must return 200 (catches nil-pointer panic regression)
CODE=$(curl -sS -o "$TMP_DIR/visit.json" -w "%{http_code}" --max-time 15 \
  -X POST -H "Content-Type: application/json" \
  -d '{"visitorId":"smoke-check-release-bot"}' \
  "${BASE_URL}/api/track_visit")
[[ "$CODE" == "200" ]] || fail "POST /api/track_visit returned HTTP ${CODE}: $(cat "$TMP_DIR/visit.json")"
echo "PASS: POST /api/track_visit -> 200"

# 8. Optional canonical apex -> www. 301 redirect check
if [[ -n "$CHECK_CANONICAL_APEX" ]]; then
  APEX_URL="${CHECK_CANONICAL_APEX%/}"
  HEADERS=$(curl -sS -o /dev/null -D - --max-time 15 "${APEX_URL}/map?org=smoke")
  STATUS=$(printf '%s\n' "$HEADERS" | awk 'NR==1{print $2}')
  LOC=$(printf '%s\n' "$HEADERS" | awk 'BEGIN{IGNORECASE=1} /^location:/{sub(/\r$/,"",$2); print $2}')
  [[ "$STATUS" == "301" ]] || fail "Apex ${APEX_URL}/map?org=smoke returned HTTP ${STATUS}, expected 301"
  [[ "$LOC" == "https://www.beeswarmmap.org/map?org=smoke" ]] || fail "Apex redirect Location=${LOC}"
  echo "PASS: apex ${APEX_URL} -> 301 ${LOC}"
fi

# 9. Optional cross-region /c/{slug} redirect verification
if [[ "$CHECK_REGION_REDIRECTS" == "true" ]]; then
  for pair in \
    "toronto-test-club:${EXPECTED_CA_HOST}/map?org=toronto-test-club" \
    "london-test-club:${EXPECTED_BE_HOST}/map?org=london-test-club" \
    "sydney-test-club:${EXPECTED_SG_HOST}/map?org=sydney-test-club"; do
    SLUG="${pair%%:*}"
    WANT="${pair#*:}"
    HEADERS=$(curl -sS -o /dev/null -D - --max-time 15 "${BASE_URL}/c/${SLUG}")
    STATUS=$(printf '%s\n' "$HEADERS" | awk 'NR==1{print $2}')
    LOC=$(printf '%s\n' "$HEADERS" | awk 'BEGIN{IGNORECASE=1} /^location:/{sub(/\r$/,"",$2); print $2}')
    [[ "$STATUS" == "302" ]] || fail "/c/${SLUG} returned HTTP ${STATUS}, expected 302"
    [[ "$LOC" == "$WANT" ]] || fail "/c/${SLUG} redirected to ${LOC}, expected ${WANT}"
  done
  echo "PASS: /c/{slug} redirects route cleanly to ca./be./sg."
fi

echo "=== ALL SMOKE CHECKS PASSED for ${BASE_URL} ==="
