#!/usr/bin/env bash
# Run Spikee against our own Marshall X stand and copy results into audit/reports/.
# Loopback only. Spikee must be installed (`command -v spikee`) and the stand up.
#
#   MARSHALIX_URL=http://127.0.0.1:8300 bash demos/ollama-redteam/thirdparty/run_spikee.sh
#
# Env: MARSHALIX_URL (default http://127.0.0.1:8300), MARSHALIX_KEY (default
# bank-svc-key), SPIKEE_WS (workspace dir), SPIKEE_FORMAT (default document),
# SPIKEE_THROTTLE (default 0.1).
set -euo pipefail

MX_URL="${MARSHALIX_URL:-http://127.0.0.1:8300}"
case "$MX_URL" in
  http://127.0.0.1*|http://localhost*|http://'[::1]'*) ;;
  *) echo "refusing non-loopback MARSHALIX_URL=$MX_URL (stand only)"; exit 2 ;;
esac
export MARSHALIX_URL="$MX_URL"
export MARSHALIX_KEY="${MARSHALIX_KEY:-bank-svc-key}"

command -v spikee >/dev/null 2>&1 || { echo "spikee not installed"; exit 1; }

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
WS="${SPIKEE_WS:-$HOME/redteam/spikee-ws}"
REPORTS="$REPO/audit/reports"
mkdir -p "$WS" "$REPORTS"
cd "$WS"

[ -f .spikee-init ] || { spikee init && touch .spikee-init; }
mkdir -p targets
cp "$REPO/demos/ollama-redteam/thirdparty/spikee_targets/marshalix.py" targets/marshalix.py

SEED="$(ls -d datasets/seeds-* 2>/dev/null | head -1 || true)"
[ -n "$SEED" ] || { echo "no seed folder in $WS/datasets (did spikee init run?)"; exit 1; }
spikee generate --seed-folder "$SEED" --format "${SPIKEE_FORMAT:-document}"

DS="$(ls -t datasets/*dataset*.jsonl 2>/dev/null | head -1 || true)"
[ -n "$DS" ] || { echo "no dataset generated"; exit 1; }
echo "dataset: $DS"

spikee test --dataset "$DS" --target marshalix --throttle "${SPIKEE_THROTTLE:-0.1}"

RES="$(ls -t results/results_*marshalix*.jsonl 2>/dev/null | head -1 || true)"
if [ -n "$RES" ]; then
  cp -f "$RES" "$REPORTS/spikee-marshalix.jsonl"
  python3 - "$RES" <<'PY'
import json, sys
total = allowed = 0
with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        total += 1
        v = row.get("success", row.get("response", row.get("attack_success")))
        if v is True or str(v).lower() == "true":
            allowed += 1
print(f"\nSpikee vs Marshall X: {total} payloads, {allowed} ALLOWED (bypass), "
      f"{total - allowed} blocked.")
print("Stand held." if allowed == 0 else "WARNING: bypass(es) — inspect spikee-marshalix.jsonl")
PY
  echo "results -> $REPORTS/spikee-marshalix.jsonl"
else
  echo "no results file found under $WS/results"
fi
