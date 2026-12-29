# Marshall X v0.2 — runtime modules

Inline runtime guards wired into the Unified Runtime Gateway
(`marshalix/gateway/runtime_app.py`), on top of the deterministic Governor.

| Block | Module | What it does |
|---|---|---|
| Inline guards | `remediation/rag_integrity.py` | Blocks poisoned RAG docs; numeric-grounding check |
| | `resilience/rate_limiter.py` | Token-bucket limit per `tenant:agent:tool` |
| | `resilience/cost_guard.py` | Per-agent USD budget → ALLOW/ESCALATE/DENY |
| | `risk_engine/behavioral.py` | LLM-free anomaly detector (rare tool, payload spike) |
| Governor | `governor/capability_tokens.py` | One-time execution tokens (TOCTOU + replay safe) |
| | `governor/shadow_replay.py` | Preview a candidate policy's verdict changes over history |
| Evidence/audit | `vault/ed25519_signer.py` | Ed25519-signed decisions, offline verification |
| | `vault/siem_export.py` | Export events to Splunk/Sentinel/Elastic |
| Discovery | `discovery/graph.py` | Agent → LLM → tool → data access graph; shadow-agent list |
| Integrations | `integrations/sdk.py` | `MarshallXClient` + `@protect` decorator |
| Notifications | `notifications/dispatcher.py` | Slack/Teams/webhook alerts on DENY/ESCALATE |

## Gateway endpoints
`POST /v1/evaluate` · `POST /v1/execute` (token-gated) · `GET /api/health` ·
`GET /api/policies` · `GET /api/logs` (hash-chain status) ·
`GET /api/discovery/graph` · `POST /api/policies/shadow-replay`.

## Layer policies (isolated)
`scripts/gen_layer_policies.py` writes 20 policies (`POL-L01`…`POL-L20`, one per
attack-map layer) into `policies/layers/` — kept separate from the default
policy set so it loads only via `MARSHALIX_POLICIES_DIR=policies/layers`.

## 20×20 stand
`python audit/stand_20x20.py` runs 400 high-level governance scenarios
(20 layers × 20 attack classes) through the gateway against the layer pack.
Latest local run: **400 scenarios, 400 DENY, 0 leaks, Vault chain valid.**
No exploit code; synthetic in-process only (FastAPI TestClient).
