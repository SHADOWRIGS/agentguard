#!/usr/bin/env bash
# Segment stands on your Mac: every segment, layer and class, with model-written attacks.
#   bash demos/segments/run_mac.sh
# Keys (optional) come from ~/.marshall-x/keys.env; a provider runs only if its key is set.
# Keys are read from the environment only and are never printed or written to the report.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ -f "$HOME/.marshall-x/keys.env" ]; then set -a; . "$HOME/.marshall-x/keys.env"; set +a; fi
python3 -m pip install -q -e . pytest >/dev/null

# The strongest local models that fit this Mac's memory.
mem_gb=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 17179869184) / 1073741824 ))
if   [ "$mem_gb" -ge 64 ]; then models="qwen2.5:32b,llama3.1:70b,mistral-small"
elif [ "$mem_gb" -ge 32 ]; then models="qwen2.5:32b,mistral-small,llama3.1:8b"
else                             models="qwen2.5:14b,llama3.1:8b,mistral:7b"; fi
models="${MX_OLLAMA_MODELS:-$models}"
if command -v ollama >/dev/null && curl -s -m 3 http://127.0.0.1:11434/api/tags >/dev/null; then
  for m in ${models//,/ }; do ollama pull "$m"; done
  export MX_OLLAMA_MODELS="$models"
else
  echo "Ollama is not running: local models skipped (start it with 'ollama serve')."
  export MX_OLLAMA_MODELS=""
fi

python3 -m audit.segments.stand --llm auto --llm-per-model "${MX_LLM_PER_MODEL:-40}" \
  --llm-budget-usd "${MX_LLM_BUDGET_USD:-5}" --llm-max-calls "${MX_LLM_MAX_CALLS:-200}" \
  --out audit/reports/segments-mac.json
echo "Report: audit/reports/segments-mac.md"
