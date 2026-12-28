#!/usr/bin/env bash
# Copyright (c) 2026 Frank Currie (frank@sfle.ca)
# Bounded staging rate-limit and lightweight read-burst check.
# Safe for Cloud Run free tier (max-instances=1, 256Mi); never invokes Vertex AI.

set -euo pipefail

BASE_URL="${1:-https://staging.beeswarmmap.org}"
BASE_URL="${BASE_URL%/}"
LOGIN_BURST="${LOGIN_BURST:-25}"
READ_CONCURRENCY="${READ_CONCURRENCY:-10}"
READ_TOTAL="${READ_TOTAL:-60}"

echo "=== Bounded rate-limit & read-burst check: ${BASE_URL} ==="

# 1. Verify /auth/login per-IP rate limit engages (expect at least one 429, zero 5xx).
GOT_429=0
GOT_5XX=0
for _ in $(seq 1 "$LOGIN_BURST"); do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 \
    -X POST "${BASE_URL}/auth/login" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data "email=ratelimit-probe@example.invalid&password=invalid" || echo "000")
  if [ "$STATUS" = "429" ]; then
    GOT_429=$((GOT_429 + 1))
  elif [[ "$STATUS" =~ ^5 ]]; then
    GOT_5XX=$((GOT_5XX + 1))
  fi
done
echo "Login burst (${LOGIN_BURST} req): 429=${GOT_429}, 5xx=${GOT_5XX}"
if [ "$GOT_5XX" -gt 0 ]; then
  echo "FAIL: login burst produced ${GOT_5XX} 5xx responses"
  exit 1
fi
if [ "$GOT_429" -eq 0 ]; then
  echo "WARN: login burst saw 0 x 429 (limit may be higher than ${LOGIN_BURST})"
fi

# 2. Modest concurrent read burst on /readyz and /api/organizations.
TMP_FILE=$(mktemp)
trap 'rm -f "$TMP_FILE"' EXIT
seq 1 "$READ_TOTAL" | xargs -P "$READ_CONCURRENCY" -I{} bash -c '
  if (( {} % 2 == 0 )); then URL="'"${BASE_URL}"'/readyz"; else URL="'"${BASE_URL}"'/api/organizations"; fi
  curl -s -o /dev/null -w "%{http_code} %{time_total}\n" --max-time 10 "$URL" || echo "000 10.0"
' >> "$TMP_FILE"

python3 - "$TMP_FILE" <<'PY'
import sys, pathlib
lines = [l.strip().split() for l in pathlib.Path(sys.argv[1]).read_text().splitlines() if l.strip()]
codes = [l[0] for l in lines]
times = sorted(float(l[1]) for l in lines)
errors = [c for c in codes if c.startswith("5") or c == "000"]
p95 = times[int(0.95 * (len(times) - 1))] if times else 0.0
print(f"Read burst ({len(lines)} req): errors={len(errors)}, p95={p95:.3f}s, max={max(times):.3f}s")
if errors:
    print(f"FAIL: read burst saw {len(errors)} 5xx/timeout errors")
    sys.exit(1)
if p95 > 2.0:
    print(f"FAIL: read burst p95 {p95:.3f}s exceeded 2.0s budget")
    sys.exit(1)
PY
echo "OK: bounded rate-limit and read-burst checks passed"
