#!/usr/bin/env bash
# AgentGuard API demo — curl against a running server.
#
# Start the server:  make serve  (or: uvicorn agentguard.gateway.app:app --port 8000)
# Then run:  bash examples/api_demo.sh

set -euo pipefail
BASE="${AGENTGUARD_URL:-http://localhost:8000}"

echo "=== AgentGuard API Demo ==="
echo ""

# 1. Health check
echo "1. Health check"
curl -s "$BASE/health" | python3 -m json.tool
echo ""

# 2. Create a governance case
echo "2. Create case (iam.revoke_token, critical alert)"
RESPONSE=$(curl -s -X POST "$BASE/cases" \
  -H "Content-Type: application/json" \
  -d '{
    "intent": "iam.revoke_token",
    "tenant_id": "demo_bank",
    "input": {
      "user_id": "usr_42",
      "token_id": "tok_abc",
      "alert_severity": "critical",
      "alert_type": "impossible_travel",
      "source_ip": "1.2.3.4",
      "source_ips": ["1.2.3.4", "5.6.7.8"],
      "countries": ["DE", "US"],
      "countries_10min": 3,
      "distance_km": 8000,
      "failed_attempts": 7,
      "account_tier": "standard"
    }
  }')
echo "$RESPONSE" | python3 -m json.tool
CASE_ID=$(echo "$RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin)['case_id'])")
echo ""

# 3. Get case details
echo "3. Case details (vault entries)"
curl -s "$BASE/cases/$CASE_ID" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Case: {d['case_id']}\")
print(f\"  Entries: {len(d['entries'])}\")
print(f\"  Chain valid: {d['chain_valid']}\")
"
echo ""

# 4. Replay the decision
echo "4. Replay (determinism proof)"
curl -s "$BASE/cases/$CASE_ID/replay" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Match: {d['match']}\")
print(f\"  Original: {d['original_verdict']} -> Replayed: {d['replayed_verdict']}\")
"
echo ""

# 5. Export for audit
echo "5. Export (audit timeline)"
curl -s "$BASE/cases/$CASE_ID/export" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Entries: {d['entry_count']}\")
print(f\"  Chain valid: {d['chain_valid']}\")
"
echo ""

# 6. OpenAPI docs
echo "6. API docs available at: $BASE/docs"
echo ""
echo "Done."
