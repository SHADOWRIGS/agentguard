#!/usr/bin/env bash
# CycloneDX 1.6 SBOM of the runtime dependencies (from uv.lock, no dev tools).
# Usage: tools/make_sbom.sh [out.json]   (needs: uv, cyclonedx-bom)
set -euo pipefail
out="${1:-sbom.cdx.json}"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
uv export --frozen --no-dev --no-hashes --no-emit-project --format requirements-txt -o "$tmp" >/dev/null
cyclonedx-py requirements "$tmp" --pyproject pyproject.toml --of JSON --sv 1.6 -o "$out"
echo "wrote $out"
