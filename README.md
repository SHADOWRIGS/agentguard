# AgentGuard

Runtime governance layer for AI agents in regulated industries (banks, fintech).

**Architecture:** Evidence Collection → Multi-Role Debate → Deterministic Governor → Sandboxed Execution → Audit Vault

**Positioning:** "They filter traffic — we prove the decision."

## Why AgentGuard

AI agents in banking can revoke tokens, block accounts, and move money. Every action needs:
- **Provable decision trail** — hash-chained audit vault, every step recorded before execution
- **EU AI Act compliance** — human oversight, transparency, proportionality checks
- **Deterministic governance** — no LLM in the decision loop; YAML policies evaluated by AST-safe engine
- **Multi-role debate** — analyst, adversary, and compliance roles argue before the governor decides

## Quick Start

```bash
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Start server (dry-run mode by default)
python -m agentguard

# Or with Docker
docker compose up
```

The server starts at `http://localhost:8000`. Open it in a browser to see the console dashboard.

## API

```bash
# Health check
curl http://localhost:8000/api/health

# Submit a case
curl -X POST http://localhost:8000/api/cases \
  -H "Content-Type: application/json" \
  -d '{
    "intent": "iam.revoke_token",
    "input": {
      "user_id": "u_12345",
      "token_id": "tok_abc789",
      "auth_log": {"failed_attempts": 7},
      "geoip": {"countries_10min": 3, "countries": ["DE","JP","BR"], "distance_km": 15000},
      "siem_alert": {"severity": "high"},
      "account_profile": {"tier": "standard"}
    }
  }'

# List cases
curl http://localhost:8000/api/cases

# Replay a decision (determinism verification)
curl -X POST http://localhost:8000/api/cases/{case_id}/replay

# Export audit package
curl http://localhost:8000/api/cases/{case_id}/export
```

## Architecture

```
┌─────────────┐    ┌──────────────┐    ┌────────────┐    ┌──────────┐    ┌───────┐
│  Evidence    │───▶│   Debate     │───▶│  Governor   │───▶│ Executor │───▶│ Vault │
│  Collectors  │    │  (3 Roles)   │    │ (No LLM)   │    │ (Sandbox)│    │(Chain)│
└─────────────┘    └──────────────┘    └────────────┘    └──────────┘    └───────┘
 SIEM, IAM,         Analyst,            YAML policies,    Allowlisted     Hash-chain
 GeoIP              Adversary,          AST-safe eval,    adapters,       append-only
                    Compliance          HMAC signing       idempotent      audit log
```

### Layers

1. **Evidence Layer** — Collects facts from SIEM webhooks, IAM/Okta, GeoIP. Builds hashed evidence bundles with PII redaction.

2. **Debate Engine** — Three LLM roles (analyst, adversary, compliance) produce structured `DebateOutput` with claims, risk scores, and policy references. They propose — they never execute.

3. **Governor** — Deterministic policy engine. No LLM, no randomness, no network. Evaluates YAML policies using an AST-safe expression evaluator. Produces signed decisions: ALLOW, DENY, ESCALATE, or REQUIRE_MORE_EVIDENCE.

4. **Executor** — Runs Governor-approved plans through sandboxed adapters. Allowlist-only, idempotent, with signature verification. Dry-run mode by default.

5. **Vault** — Append-only hash-chain audit log. Write-ahead: no record = no action. Supports determinism replay and audit export.

### Verdicts

| Verdict | Meaning |
|---------|---------|
| `ALLOW` | Action approved, executor runs the plan |
| `DENY` | Action blocked by policy rule |
| `ESCALATE` | Needs human review (role conflict, no rule matched) |
| `REQUIRE_MORE_EVIDENCE` | Missing required evidence types |

## Policy DSL

Policies are YAML files in `policies/`:

```yaml
policy: POL-IAM-007
version: 3
scope: action.revoke_token
required_evidence:
  - auth_log
  - geoip
  - account_profile

deny_if:
  - id: D1
    when: "account_profile_tier == 'privileged' and not has_manager_ack"
  - id: D2
    when: "adversary_risk_flag_false_positive_travel and geoip_distance_km < 500"

allow_if:
  - id: A1
    when: "geoip_countries_10min >= 3 and auth_log_failed_attempts >= 5"
  - id: A2
    when: "siem_alert_severity == 'critical' and account_profile_tier != 'privileged'"

escalate_to: "role:soc_lead"
```

## Project Structure

```
agentguard/
├── models.py              # Core domain models (Pydantic)
├── config.py              # Settings from environment
├── evidence/
│   ├── collector.py       # Evidence collection + PII redaction
│   ├── bundle.py          # Bundle management
│   └── collectors/        # SIEM, IAM, GeoIP collectors
├── debate/
│   ├── orchestrator.py    # Multi-role debate orchestrator
│   └── roles/             # Role prompt templates (analyst, adversary, compliance)
├── governor/
│   ├── dsl.py             # Policy DSL parser (YAML → typed structures)
│   ├── engine.py          # Deterministic governor (AST-safe eval)
│   └── sign.py            # Decision signing (HMAC-SHA256)
├── executor/
│   ├── engine.py          # Execution engine with allowlist
│   ├── idempotency.py     # Idempotency store
│   ├── allowlist.yaml     # Tool allowlist
│   └── adapters/          # IAM revoke, IAM block adapters
├── vault/
│   ├── store.py           # Append-only hash-chain vault
│   ├── replay.py          # Decision replay for determinism verification
│   └── export.py          # Audit export
├── gateway/
│   ├── app.py             # FastAPI gateway (API + console)
│   └── deps.py            # Dependency injection
└── console/
    └── templates/         # HTMX dashboard templates
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `AGENTGUARD_DRY_RUN` | `true` | Executor simulates actions instead of running them |
| `AGENTGUARD_POLICIES_DIR` | `policies/` | Directory containing YAML policy files |
| `AGENTGUARD_LOG_LEVEL` | `INFO` | Logging level |
| `AGENTGUARD_SIGNING_KEY` | `agentguard-dev-key` | HMAC key for decision signing |

## Business Model

B2B SaaS for banks/fintech: subscription platform, design-partner pilots, integrations.

See [MONETIZATION.md](MONETIZATION.md) for pricing, [ROADMAP.md](ROADMAP.md) for timeline, [PLAN-7-DAYS.md](PLAN-7-DAYS.md) for MVP sprint plan.

## License

Proprietary — All rights reserved.
