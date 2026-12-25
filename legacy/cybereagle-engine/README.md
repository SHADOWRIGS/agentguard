# AgentGuard

**Deterministic governance layer for AI agents in regulated environments.**

AgentGuard sits between LLM agents and real-world actions, ensuring no action executes without deterministic policy verification and every decision is reproducible for audit.

## Architecture

```
REQUEST → EVIDENCE → DEBATE (LLM) → GOVERNOR (deterministic) → EXECUTION → AUDIT
```

Three separated layers:

1. **Debate Engine** — Multiple LLM roles (Analyst, Adversary, Compliance) argue for/against an action using the same evidence snapshot. They propose; they never execute.
2. **Governor** — Deterministic policy engine (no LLM). Evaluates versioned YAML rules against structured debate output. Only it makes the decision.
3. **Execution Layer** — Sandboxed tool adapters with allow-list, idempotency, and least privilege. Executes only what Governor signed.

Everything writes to the **Evidence Vault** — an append-only hash chain where any decision can be replayed and proven to a regulator.

## Quick Start

```bash
# Install
pip install -e ".[dev]"

# Run tests (80 tests)
pytest tests/ -v

# Start the API server
uvicorn agentguard.gateway.app:app --host 0.0.0.0 --port 8000

# Start the console UI
uvicorn agentguard.console.app:console_app --host 0.0.0.0 --port 8001
```

### Docker

```bash
docker-compose up
# API: http://localhost:8000
# Console: http://localhost:8001
```

## Usage

### Create a case

```bash
curl -X POST http://localhost:8000/cases \
  -H "Content-Type: application/json" \
  -d '{
    "intent": "iam.revoke_token",
    "input": {
      "user_id": "usr_42",
      "token_id": "tok_abc",
      "alert_severity": "critical",
      "countries_10min": 3,
      "distance_km": 8000,
      "failed_attempts": 7,
      "account_tier": "standard"
    }
  }'
```

### Verdicts

| Verdict | Meaning |
|---------|---------|
| `ALLOW` | Policy rules matched; action plan signed and executed (or dry-run simulated) |
| `DENY` | Deny rule triggered; nothing executes |
| `ESCALATE` | No clear rule or role conflict; sent to human reviewer |
| `REQUIRE_MORE_EVIDENCE` | Missing required evidence types; re-collect and retry |

### Replay a decision

```bash
curl http://localhost:8000/cases/{case_id}/replay
```

### Export for audit

```bash
curl http://localhost:8000/cases/{case_id}/export
```

## Project Structure

```
agentguard/
  agentguard/
    gateway/        # FastAPI entry point, orchestrator
    evidence/       # Collectors (SIEM, IAM, GeoIP), bundle builder, PII redaction
    debate/         # LLM roles, schema, orchestrator, prompt-injection sanitizer
    governor/       # Policy DSL (YAML→rules), deterministic engine, Ed25519 signing
    executor/       # Allow-list, Okta adapter, idempotency, dry-run mode
    vault/          # Append-only hash chain, anchor, replay, export
    console/        # HTMX dashboard (cases, timeline, replay, export)
    models.py       # Core domain models (Pydantic)
    config.py       # Environment-based configuration
  policies/         # Versioned YAML policy files
  tests/            # 80 tests covering all components + end-to-end + gateway
  docker-compose.yaml
  Dockerfile
```

## Key Invariants

- **LLM never decides.** Debate roles propose; Governor (deterministic code) decides.
- **No evidence, no debate.** Bundle is frozen and hashed before any role sees it.
- **No record, no action.** Vault write is part of the transaction; if it fails, execution doesn't happen.
- **Replay = proof.** Same inputs through Governor always produce the same verdict.
- **Dry-run by default.** First deployment simulates all actions; real execution requires explicit opt-in.

## Configuration

Environment variables (see `config.py`):

| Variable | Default | Description |
|----------|---------|-------------|
| `AGENTGUARD_DRY_RUN` | `true` | Simulate all executions |
| `AGENTGUARD_MODEL_URL` | `http://localhost:11434/v1` | LLM endpoint (Ollama) |
| `AGENTGUARD_MODEL_NAME` | `llama3.1` | Model for debate roles |
| `AGENTGUARD_POLICIES_DIR` | `policies` | Directory with YAML policies |
| `AGENTGUARD_CONFLICT_THRESHOLD` | `0.5` | Risk score divergence that triggers ESCALATE |

## Policy DSL

```yaml
policy: POL-IAM-007
version: 3
scope: iam.revoke_token
required_evidence: [auth_log, geoip, account_profile]

deny_if:
  - id: D1
    when: 'account.tier == "privileged" and not evidence.has("manager_ack")'

allow_if:
  - id: A1
    when: 'geoip.countries_10min >= 3 and auth_log.failed_attempts >= 5'

escalate_to: role:soc_lead
```

Safe expression evaluator — no `eval()`. Supports: `==`, `!=`, `>=`, `<=`, `>`, `<`, `and`, `or`, `not`, `contains`, `has()`.
