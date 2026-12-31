# Threat model (STRIDE)

Scope: the runtime gateway, Governor, executor, vault, console and SDKs, as
deployed by one customer. Trust boundaries: (1) agent → gateway, (2) gateway →
connectors (Okta, payments, SIEM, anchors), (3) reviewer → console, (4)
operator → host and database.

Assumptions: the host and the signing keys are protected by the customer; the
agent and anything the agent reads (prompts, RAG documents, tool output, MCP
manifests) are untrusted.

| STRIDE | Threat | Control | Test / evidence | Residual risk |
|---|---|---|---|---|
| Spoofing | Agent pretends to be another agent | Agent HMAC over the raw body, intents pinned per agent, token bound to tenant/agent | `tests/test_agent_identity*.py`, `tests/test_runtime_gateway.py` | Shared secrets per agent; no mTLS in the gateway itself |
| Spoofing | Forged reviewer approval | Reviewer signs on own device (Ed25519 or WebAuthn), server keeps public keys only, approver keys separate | `tests/test_webauthn.py`, `tests/test_client_signed_approvals.py` | Default HMAC reviewer signature when no reviewer keys are configured |
| Spoofing | Look-alike connector host (DNS rebinding, SSRF) | Resolve once, every address public, connect to the pinned IP with SNI, https only, no redirects, host allow-list | `tests/test_okta*.py`, `tests/test_payment_adapters.py` | — |
| Tampering | Arguments changed between decision and execution (TOCTOU) | One-shot capability token over the canonical args hash, expiry, single-use claim in the vault | `tests/test_runtime_gateway.py::test_token_single_use_and_tamper`, `tests/test_approval_race.py` (1×200, 9×409) | — |
| Tampering | Vault rows edited or cut | Hash chain, fail-closed checkpoint, Ed25519 signatures, Merkle proofs, external anchors (S3 Object Lock, RFC 3161) | `tests/test_vault*.py`, `tests/test_anchor_merkle.py` | Without an external anchor a host admin can rebuild the whole chain |
| Tampering | MCP server changes its tools after review | Manifest fingerprint pinned; changed manifest or new tool → DENY | `tests/test_mcp_catalog.py` | Only for servers registered in the catalog unless `MARSHALL_X_MCP_CATALOG=enforce` |
| Tampering | Type confusion in evidence (`false` where a number belongs) | Allow rules are type-strict; deny rules fail closed on errors | `tests/test_policy_interop.py::test_allow_rules_are_type_strict`, `audit/interop_diff.py` | — |
| Repudiation | Operator denies a decision or approval | Signed decision with key id, signed approvals, offline verifier, evidence pack with manifest signature | `tests/test_evidence_pack.py`, `docs/VERIFY_OFFLINE.md` | — |
| Information disclosure | PII leaves through a tool call | Inline masking with token bound to masked args, PII redaction in SIEM export, crypto-shredding store | `tests/test_inline_mask.py`, `tests/test_pii_gdpr.py` | Masking is pattern-based (email, phone, Luhn cards, IBAN, passport, ICD-10); free-text names are not detected |
| Information disclosure | Secrets in arguments | Secret scanner → DENY `SECRET_IN_ARGS` | `tests/test_detectors.py` | Unknown key formats |
| Information disclosure | Metrics leak | Labels carry verdicts, rules and tenant ids only; optional bearer token | `tests/test_observability.py` | `/metrics` is open when `MARSHALL_X_METRICS_TOKEN` is unset |
| Denial of service | Flood or oversized input | Input size limits, NaN/Inf refusal, per-agent and per-caller rate limits and budgets | stand 20×20 L19 | In-memory limiter windows reset on restart (Redis velocity available) |
| Denial of service | Connector outage cascades | Circuit breakers, fail-closed verdicts, timeouts | `tests/test_payment_adapters.py::test_breaker_opens` | Gateway down blocks agents in enforce mode by design |
| Elevation of privilege | Prompt injection makes the policy allow | Models never decide; Governor reads evidence only; classifier can only escalate; ALLOW needs collector-attested evidence in live mode | stand detailed evasion 3702/3702, `audit/redteam.py` 9/9 | Detector recall on unseen phrasing (0.7 on hand-written, 0.46 on indirect Lakera set) |
| Elevation of privilege | Mode or guardian loosens a decision | Modes and guardian can only tighten; revive and mode changes need an approver | `tests/test_agent_control.py`, `tests/test_guardian.py` | — |
| Elevation of privilege | Insecure live start | `assert_prod_safe` refuses dev keys, short keys, empty API keys, `:memory:` vault, HMAC signing | `tests/test_failclosed*.py`, `tests/test_keyring_and_prod_gate.py` | — |

Supply chain: CycloneDX SBOM, signed images (cosign keyless in CI), pinned
lock file. Known open item: `pillow` (pulled in by `fpdf2` for PDF reports)
has CVE-2026-137940 with no fixed release at the time of writing.
