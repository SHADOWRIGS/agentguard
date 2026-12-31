# Capability map: the 8 groups of the AI-agent security category

Status as of 2026-12-30, branch `claude/marshall-x-7-layers` (PR #55).
**Has** = in code with tests. **Partial** = works but with a stated limit.
**No** = not built. "Mock" = adapter with the real interface and no real account.

## 1. Runtime protection

| Capability | Status | Where | Proof |
|---|---|---|---|
| Gateway the agent goes through | Has | `marshall_x/gateway/runtime_app.py` (`/v1/evaluate`, `/v1/execute`) | `tests/test_runtime_gateway.py`, stand 20×20 |
| ALLOW / DENY / ESCALATE (+ STEER, CONFIRM) | Has | `marshall_x/governor/engine.py` | `tests/test_governor.py`, 400/400 stand |
| Prompt-injection, jailbreak detectors | Partial | rules + local classifier `marshall_x/detectors/` | Held-out recall 0.88 / FP 0.013; hand-written recall 0.7 / FP 0.1; Lakera direct 87 %, indirect 46 % (`docs/METRICS.md`) |
| Data-leak detection (secrets, PII) | Has | `LeakDetector`, `vault/pii.py` | `tests/test_detectors.py`, `tests/test_pii_gdpr.py` |
| Harmful-content detection | No | — | Out of scope: we govern actions, not chat text |
| Tool-call and MCP control | Has | allow-lists, `mcp_catalog.py` (pin, rug-pull deny), POL-MCP-001 | `tests/test_mcp_catalog.py`, `tests/test_guard_allowlists.py` |
| Circuit breaker, rate limiting | Has | `net_safety.CircuitBreaker`, `TenantRateLimiter`, budgets | `tests/test_okta*.py`, `tests/test_payment_adapters.py` |
| Inline transformation (masking, request change) | Has | `MARSHALL_X_MASK_INTENTS`: PII masked, token bound to masked args | `tests/test_inline_mask.py` |

## 2. Policies and control

| Capability | Status | Where | Proof |
|---|---|---|---|
| Policy editor | Has | console "Policy editor", `/api/policies/{id}/validate`, `/publish` | `tests/test_policy_editor.py` |
| Ready rule packs | Has | 53 policies: 20 layer, 20 banking, 8 vertical (MCP, ops, fin, travel ×2, supply chain, telecom, med), API | stand verticals: 222 attacks, 0 bypasses, 0/28 FP |
| Dual control for dangerous actions | Has | `dual_approval_intents`, four-eyes, SLA auto-DENY | `tests/test_approval_race.py` (10 parallel HTTP approvals: 1×200, 9×409, one execution) |
| Policies per role and tenant | Has | `tenancy.py` overlay per tenant, approver keys | `tests/test_tenancy.py` |
| Policy versioning | Has | `governor/policy_store.py`: versions in the vault, dry-run on history, approver publish | `tests/test_policy_editor.py` |
| Export / import (OPA/Rego, Cedar) | Has | `governor/interop.py` | `audit/interop_diff.py`: 5300 cases vs real OPA 1.0 and Cedar, 0 disagreements |
| Per-agent enforcement mode | Has | observe / guide / confirm / block, never loosens | `tests/test_agent_control.py` |

## 3. Discovery and inventory

| Capability | Status | Where | Proof |
|---|---|---|---|
| Agents in code | Has | `discovery/code_scan.py` | `tests/test_discovery*.py` |
| Agents in SaaS | Partial | `discovery/saas_audit.py` reads exported audit logs; no live SaaS API | same |
| Agents on endpoints | Partial | `discovery/endpoint.py` reads a collected snapshot | same |
| Cloud (AWS / Azure / GCP) | Mock | signatures and proxy-log matching only | — |
| Map of rights and connections | Has | `discovery/graph.py`, `/api/discovery/graph` | `tests/test_runtime_gateway.py` |
| Agent risk score | Has | `governance/agent_control.risk`, factors listed | `tests/test_agent_control.py` |
| Agent owner | Has | `/api/agents/{id}/owner` (approver) | same |

## 4. Audit and evidence

| Capability | Status | Where | Proof |
|---|---|---|---|
| Log of every agent action | Has | hash-chained vault (SQLite; Postgres schema with append-only role) | `tests/test_vault*.py`, `tests/test_pg_redis_backends.py` |
| Export to SIEM | Has | Splunk HEC, Sentinel, Elastic; https, SSRF checks, PII redaction, retry | `tests/test_siem_export.py` (no live SIEM) |
| Compliance reports | Has | evidence pack, proof certificate, white-label tenant report | `tests/test_evidence_pack.py` |
| Immutable storage, signatures | Has | Ed25519 + key_id, Merkle proofs, anchors: file, webhook, S3 Object Lock, RFC 3161 | `tests/test_anchor_merkle.py` (no live TSA or S3) |

## 5. Interface

| Capability | Status | Where |
|---|---|---|
| Risk dashboard | Has | console "Risk and cost" |
| Agent list | Has | console "Agents", "Activity" |
| Incident view | Has | console "Decisions", "Waiting for a person", case timeline |
| Policy editor | Has | console "Policy editor" |
| Notifications | Partial | alert webhook on DENY/ESCALATE, Prometheus alert rules; no e-mail/Slack sender built in |

## 6. Integrations

| Capability | Status | Where |
|---|---|---|
| LangChain / LangGraph, LlamaIndex, CrewAI, AutoGen | Has | `integrations/middleware.py` (`tests/test_middleware.py`); LangGraph checked in a real compiled graph (`tests/test_agent_pack.py`, langgraph 1.3.6) |
| OpenAI / Anthropic tool calls | Has | same |
| MCP | Has | catalog + POL-MCP-001 + `components/guard` MCP proxy |
| n8n | Has | `/v1/integrations/n8n` + importable workflow `integrations/n8n/marshall-x-guard.workflow.json`, run in a real n8n 2.50 (shadow / enforce / gateway down) |
| Agent starter pack: tool and MCP pins, egress, rate | Has | `policies/packs/agent-starter.yaml`, `governor/agent_pack.py` |
| 48-hour Shadow Scan window and proposed pins | Has | `/api/shadow/start`, `/status`, `/report`; `docs/SHADOW_PILOT.md` |
| Copilot Studio, Agentforce, Azure AI Foundry | Mock | `/v1/integrations/{platform}` |
| Cloud platforms | Mock | — |
| SDK / API | Has | Python SDK, TypeScript SDK (`sdk/typescript`, e2e against the real gateway), REST |
| Okta, Stripe, Adyen, ERP | Partial | Okta real connector; Stripe/Adyen/ERP executors mock unless keys are set (`tests/test_payment_adapters.py`) |

## 7. Red-teaming and testing

| Capability | Status | Where |
|---|---|---|
| Pre-launch agent scanner | Partial | `audit/redteam.py` (9 attacks), stands against a policy set; not a scanner of a third-party agent's prompt |
| Attack sets | Has | 20×20 (400), detailed evasion (3702 checks), verticals (222) |
| Continuous testing | Has | `.github/workflows/stand-attacks.yml` on every PR and nightly |
| Vulnerability reports | Has | `docs/STAND_REPORT_*.md`, `docs/METRICS.md` |

## 8. Additional

| Capability | Status | Where |
|---|---|---|
| Cost / usage control | Has | budgets per agent and caller, `/api/cost-value` |
| Behavioural analytics | Partial | `risk_engine/behavioral.py` (per-agent baseline), drift view in console |
| Guardian agent | Has | `governance/guardian.py`: deterministic, tighten-only (`tests/test_guardian.py`) |
| On-prem / private cloud | Has | Docker image (non-root), Helm chart, offline install (`docs/OFFLINE_INSTALL.md`) |
| Compliance mappings | Has | `docs/COMPLIANCE_MAP.md` (OWASP Agentic Top 10, EU AI Act, NIST AI RMF, ISO/IEC 42001), `docs/DORA_ANNEX.md` |

Not code and not claimed: SOC 2, ISO certification, a team.
