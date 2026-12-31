# Marshall X scorecard, re-scored on test evidence (2026-12-30)

The owner's comparison matrix (0–5) from the 2026-12-28 audit, with the
Marshall X column re-scored only on what a test or a measurement in this repo
shows. Competitor columns are the owner's figures from public sources and are
not re-checked here.

| Criterion | Was | Now | Evidence | What still holds it back |
|---|---|---|---|---|
| Latency without an LLM, FP baseline | 1 | 4 | Whole request p50 2.89 / p95 3.44 / p99 4.26 ms (sign + vault write); Governor alone p99 0.18 ms; FP 0 of 41 and 0 of 28 safe cases (`docs/METRICS.md`) | Engine-only p99 is above Microsoft AGT's published < 0.1 ms |
| Indirect injection and MCP rug pull | 2 | 3 | MCP manifest pinning, changed manifest / unreviewed tool → DENY (`tests/test_mcp_catalog.py`); local classifier: Lakera direct set 87 %, indirect 46 % | Weak ML recall on indirect injection; no large-model detector measured |
| LLM isolated from the policy engine | 3 | 5 | Models are advisory only; loader refuses rules on model output; allow rules type-strict; exported Rego/Cedar agree with the engine on 5300 cases against real OPA 1.0 and Cedar (`audit/interop_diff.py`) | — |
| Log cryptography (chain, WORM/TSA, non-repudiation) | 2 | 4 | Ed25519 + key id, offline verifier, Merkle proofs, anchors (S3 Object Lock, RFC 3161, webhook, file), signed evidence pack and proof certificate (`tests/test_anchor_merkle.py`, `tests/test_evidence_pack.py`) | Live TSA and S3 Object Lock not exercised from the sandbox |
| Human oversight (four-eyes, WebAuthn) | 2 | 4 | Four-eyes, SLA auto-DENY, WebAuthn ES256/EdDSA bound to case + evidence + answer, offline re-check, 4 modes per agent, kill-switch (`tests/test_webauthn.py`, `tests/test_agent_control.py`) | WebAuthn tested with software authenticators, not a hardware key |
| Idempotency, TOCTOU, HA | 1 | 4 | 10 parallel HTTP approvals → 1×200, 9×409, one execution (`tests/test_approval_race.py`); Postgres 16 + Redis on real servers, chain valid at 32 writers; Okta and payment circuit breakers | No multi-node failover test; 512 rps at 32 writers on one host |
| Integrations | 1 | 3 | LangChain/LangGraph, LlamaIndex, CrewAI, AutoGen, OpenAI/Anthropic, MCP, Python + TypeScript SDK (e2e on the real gateway), Okta real | Copilot Studio, Agentforce, n8n, SIEM, Stripe/Adyen/ERP tested on mocks only |
| TPRM / regulator | 2 | 3 | Compliance map (OWASP Agentic Top 10, EU AI Act, NIST AI RMF, ISO 42001), STRIDE, SBOM, non-root image, cosign signing, one brand in the code | No SOC 2 / ISO certification; one open CVE in a dependency (pillow via fpdf2) |
| Pilot simplicity (shadow scan, multi-tenant) | 1 | 4 | `python -m marshall_x.demo` one command, 48-hour Shadow Scan, multi-tenant policies/keys/reports, Helm chart, offline install | Not yet run at a customer |
