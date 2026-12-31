# Compliance mapping

How Marshall X features support the controls in four frameworks. This is our
own mapping for a customer's assessment, not a certification and not legal
advice. "Supports" means Marshall X produces the control or its evidence; the
customer still owns the obligation. Each row names the code and the test that
shows it.

## OWASP Top 10 for Agentic Applications (2026)

| ID | Risk | What Marshall X does | Code / proof |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | Injection rules + local classifier on every argument and RAG text; a suspicious ALLOW goes to a person; deterministic policy decides, never a model | `detectors/`, `remediation/rag_integrity.py`; stand 20×20, Lakera eval in `docs/METRICS.md` |
| ASI02 | Tool Misuse and Exploitation | Tool and egress allow-lists, per-intent policies, one-shot capability tokens bound to the exact arguments, payment caps | `guards/engine.py`, `governor/capability_tokens.py`, `executor/adapters/payments.py`; `tests/test_runtime_gateway.py` |
| ASI03 | Identity and Privilege Abuse | Agent identity (HMAC-signed body), intents pinned per agent, JIT grants with expiry, tenant isolation, approver-only changes | `gateway/agent_identity.py`, `governance/agent_control.py`, `tenancy.py`; `tests/test_agent_control.py`, `tests/test_tenancy.py` |
| ASI04 | Agentic Supply Chain Vulnerabilities | MCP catalog: manifest fingerprint pinned by an approver, changed manifest or unreviewed tool is DENY; SBOM, signed images | `mcp_catalog.py`, `tools/make_sbom.sh`, `.github/workflows/release.yml`; `tests/test_mcp_catalog.py` |
| ASI05 | Unexpected Code Execution | Shell/SQL injection and SSRF detectors in arguments, freeform command parameters scored as risky in MCP tools, executor only runs allow-listed adapters | `remediation/payload_scan.py`; stand detailed evasion |
| ASI06 | Memory and Context Poisoning | RAG integrity check (zero-width, hidden instructions) before the policy; evidence frozen and hashed before the decision | `remediation/rag_integrity.py`, `models.EvidenceBundle` |
| ASI07 | Insecure Inter-Agent Communication | Each agent call signed and bound to its own identity; capability token bound to tenant/agent subject, cannot be replayed by another agent | `tests/test_runtime_gateway.py::test_token_*` |
| ASI08 | Cascading Failures | Fail-closed gateway (no verdict = blocked), circuit breakers on connectors, rate and budget limits, global and per-agent kill-switch | `net_safety.py`, `resilience/`; `tests/test_agent_control.py` |
| ASI09 | Human-Agent Trust Exploitation | Reviewer sees frozen evidence; deny rules re-checked at approval; four-eyes; WebAuthn signature bound to case, evidence hash and answer | `gateway/approvals.py`, `gateway/webauthn.py`; `tests/test_webauthn.py` |
| ASI10 | Rogue Agents | Behaviour baseline, risk score, guardian agent (injection burst, deny spike, read-then-send), kill-switch | `risk_engine/behavioral.py`, `governance/guardian.py`; `tests/test_guardian.py` |

## EU AI Act (Regulation (EU) 2024/1689)

| Article | Obligation (short) | Marshall X support |
|---|---|---|
| Art. 9 | Risk management system | Policies per intent, dry-run of a policy change on past cases before publishing, stand runs per release |
| Art. 12 | Record-keeping (automatic logs) | Every request, evidence bundle, decision, approval and execution in a hash-chained vault, Ed25519-signed, Merkle proofs, external anchor |
| Art. 13 | Transparency to deployers | Each decision names its policy, version, rule and evidence hash; `docs/WHAT_IT_DOES.md` states the limits |
| Art. 14 | Human oversight | ESCALATE / CONFIRM queue, four-eyes, approver keys, WebAuthn on the reviewer's device, kill-switch, confirm mode per agent |
| Art. 15 | Accuracy, robustness, cybersecurity | Fail-closed design, published FP and bypass numbers (`docs/METRICS.md`), threat model (`docs/THREAT_MODEL.md`) |
| Art. 19 / 26(6) | Keep automatically generated logs (deployers: at least six months) | Vault is append-only (Postgres role has no UPDATE/DELETE); retention is the operator's storage policy |
| Art. 26(5) | Deployers monitor operation | Prometheus metrics, alert rules, guardian findings, risk view |
| Art. 72 / 73 | Post-market monitoring, serious incidents | Evidence pack per case and signed proof certificate for an incident file |

## NIST AI RMF 1.0 (and the Generative AI profile, NIST AI 600-1)

| Function | Marshall X support |
|---|---|
| GOVERN | Owner per agent, approver-only policy publishing with history, tenant-level policies, documented limits |
| MAP | Discovery (code, SaaS logs, endpoints), access graph, MCP catalog with risk, agent inventory |
| MEASURE | Stands with bypass and FP rates, detector recall/FP/latency on held-out and public sets, p50/p95/p99, policy-export differential check |
| MANAGE | Runtime enforcement, modes, kill-switch, guardian, incident evidence packs |

## ISO/IEC 42001:2023 (AI management system)

| Clause | Marshall X support |
|---|---|
| 6.1 Actions to address risks | Risk score per agent and MCP server, policies per intent |
| 8 Operation | Runtime controls on every agent action; change control for policies |
| 9 Performance evaluation | Metrics, stand reports, audit trail that can be replayed |
| 10 Improvement | Stand failures become policy or detector fixes with a regression test |

DORA (EU 2022/2554) ICT-risk evidence is covered in `docs/DORA_ANNEX.md`.
