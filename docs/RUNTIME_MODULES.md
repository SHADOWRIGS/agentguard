# Marshall X runtime gateway (v0.2)

One request path, `POST /v1/evaluate` in `marshall_x/gateway/runtime_app.py`. Every
check can only make the verdict stricter.

| # | Check | Module | Verdict |
|---|---|---|---|
| 1 | Oversized payload, NaN/Inf, malformed intent | `runtime_app.py` | DENY |
| 2 | Rate limit per agent **and per caller** (API key + tenant) | `resilience/rate_limiter.py` | DENY |
| 3 | Budget per agent **and per caller** | `resilience/cost_guard.py` | DENY / ESCALATE |
| 4 | Injection in `rag_context` (zero-width, homoglyph, leetspeak, base64) | `remediation/rag_integrity.py` | DENY |
| 4b | Payload detectors over every value: injection in any text field, homoglyph or bad-checksum IBAN, SSRF URL, shell metacharacters, SQL injection, colliding evidence keys | `remediation/payload_scan.py` | DENY |
| 5 | Behaviour anomaly (rare tool, payload spike) | `risk_engine/behavioral.py` | ALLOW → ESCALATE |
| 6 | Access graph, shadow agents | `discovery/graph.py` | — |
| 7 | Deterministic Governor over YAML policies; a deny rule that cannot be evaluated is a DENY | `governor/engine.py` | any |
| 8 | Evidence attestation: ALLOW only with a collector HMAC (`MARSHALL_X_COLLECTOR_KEY`) | `runtime_app.attest` | ALLOW → ESCALATE |

An ALLOW carries a one-shot capability token (`governor/capability_tokens.py`) bound to the
action, the exact arguments and the tenant/agent it was issued to. `POST /v1/execute`
consumes it once and takes a vault claim, so a replay fails after a restart too.
Decisions are Ed25519-signed (`vault/ed25519_signer.py`) into the SQLite hash-chained vault,
and optionally sent to a SIEM (`vault/siem_export.py`) and a webhook (`notifications/dispatcher.py`).

Other endpoints: `GET /api/health`, `GET /api/policies`, `GET /api/logs`,
`GET /api/discovery/graph`, `POST /api/policies/shadow-replay` (candidate policy over vault history).

SDK: `marshall_x/integrations/sdk.py` (`MarshallXClient.protect`). Example agent: `examples/banking_agent.py`.

## Policies
`tools/gen_layer_policies.py` writes POL-L01..POL-L20 (one per attack-map layer) into `policies/`,
loaded together with the existing policies.

## Stands
- `python3 -m audit.stand_20x20` — 400 attack classes, each from clean evidence plus one detector signal, plus controls.
- `python3 -m audit.stand_detailed` — evasion techniques on all 400 classes (see `docs/archive/STAND_REPORT_2026-12-29.md`).

Signals on the 20×20 stand are synthetic: it checks decisions. The detailed stand also sends real
payloads (injected text, IBANs, URLs, commands, SQL) through the gateway's own detectors.
