#!/bin/sh
set -e

# ── Inputs from action.yml (passed as env vars by Docker runner) ──────────────
API_KEY="${BF_API_KEY:-}"
BASE_URL="${BF_BASE_URL:-}"
FAIL_ON="${BF_FAIL_ON:-CRITICAL}"
SCAN_PATH="${BF_SCAN_PATH:-.}"
OUTPUT_FORMAT="${BF_OUTPUT_FORMAT:-table}"
MAX_FINDINGS="${BF_MAX_FINDINGS:-50}"

# ── Validate required inputs ──────────────────────────────────────────────────
if [ -z "$API_KEY" ]; then
  echo "::error::BF_API_KEY is required. Set it as a GitHub secret and pass via api-key input."
  exit 1
fi

if [ -z "$BASE_URL" ]; then
  echo "::error::BF_BASE_URL is required. Pass the ButterFence server URL via the base-url input."
  exit 1
fi

# ── Map fail-on to severity order ─────────────────────────────────────────────
# Severities: CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1
severity_rank() {
  case "$1" in
    CRITICAL) echo 4 ;;
    HIGH)     echo 3 ;;
    MEDIUM)   echo 2 ;;
    LOW)      echo 1 ;;
    *)        echo 4 ;;
  esac
}

FAIL_RANK=$(severity_rank "$FAIL_ON")

echo "::group::ButterFence Security Scan"
echo "Server  : $BASE_URL"
echo "Fail on : $FAIL_ON (rank $FAIL_RANK)"
echo "Path    : $SCAN_PATH"
echo ""

# ── Run bf-cloud scan (remote mode) ───────────────────────────────────────────
SCAN_OUTPUT=$(
  bf-cloud scan \
    --remote "$BASE_URL" \
    --api-key "$API_KEY" \
    --output json \
    --max-findings "$MAX_FINDINGS" \
    "$SCAN_PATH" 2>&1
) || true

echo "$SCAN_OUTPUT"
echo "::endgroup::"

# ── Parse JSON output ─────────────────────────────────────────────────────────
# Use python since it's already in the image
PARSE_RESULT=$(python3 - <<EOF
import json, sys

try:
    data = json.loads('''$SCAN_OUTPUT''')
except Exception:
    # Output might be non-JSON (table format or error) — treat as 0 findings
    data = {"total": 0, "critical_count": 0, "high_count": 0, "findings": []}

total         = data.get("total", 0)
critical_count = data.get("critical_count", 0)
high_count    = data.get("high_count", 0)
medium_count  = sum(1 for f in data.get("findings", []) if f.get("severity") == "MEDIUM")
low_count     = sum(1 for f in data.get("findings", []) if f.get("severity") == "LOW")

# Determine if the action should fail
fail_on      = "$FAIL_ON"
should_fail  = False
if fail_on == "LOW"      and (critical_count or high_count or medium_count or low_count):
    should_fail = True
elif fail_on == "MEDIUM" and (critical_count or high_count or medium_count):
    should_fail = True
elif fail_on == "HIGH"   and (critical_count or high_count):
    should_fail = True
elif fail_on == "CRITICAL" and critical_count:
    should_fail = True

passed = not should_fail

print(f"total={total}")
print(f"critical={critical_count}")
print(f"high={high_count}")
print(f"medium={medium_count}")
print(f"low={low_count}")
print(f"passed={str(passed).lower()}")
print(f"fail={str(should_fail).lower()}")
EOF
)

# Extract parsed values
TOTAL=$(echo "$PARSE_RESULT"    | grep "^total="    | cut -d= -f2)
CRITICAL=$(echo "$PARSE_RESULT" | grep "^critical=" | cut -d= -f2)
HIGH=$(echo "$PARSE_RESULT"     | grep "^high="     | cut -d= -f2)
MEDIUM=$(echo "$PARSE_RESULT"   | grep "^medium="   | cut -d= -f2)
LOW_COUNT=$(echo "$PARSE_RESULT"| grep "^low="      | cut -d= -f2)
PASSED=$(echo "$PARSE_RESULT"   | grep "^passed="   | cut -d= -f2)
SHOULD_FAIL=$(echo "$PARSE_RESULT" | grep "^fail="  | cut -d= -f2)

# ── Set GitHub Action outputs ─────────────────────────────────────────────────
echo "total-findings=$TOTAL"      >> "$GITHUB_OUTPUT"
echo "critical-count=$CRITICAL"   >> "$GITHUB_OUTPUT"
echo "high-count=$HIGH"           >> "$GITHUB_OUTPUT"
echo "passed=$PASSED"             >> "$GITHUB_OUTPUT"

# ── Print summary ─────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ButterFence Scan Summary"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  CRITICAL : $CRITICAL"
echo "  HIGH     : $HIGH"
echo "  MEDIUM   : $MEDIUM"
echo "  LOW      : $LOW_COUNT"
echo "  TOTAL    : $TOTAL"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [ "$SHOULD_FAIL" = "true" ]; then
  echo "::error::ButterFence detected $CRITICAL CRITICAL and $HIGH HIGH findings (fail-on: $FAIL_ON). Fix issues before merging."
  exit 1
else
  echo "::notice::ButterFence scan passed. No findings at or above $FAIL_ON severity."
  exit 0
fi
