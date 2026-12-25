# Provenant

**Runtime governance for AI agents. Prove every decision.**

> Working name: **Provenant** (from *provenance* — the proven chain of where a
> decision came from and why). The Python package is still imported as
> `agentguard`; the product name is being finalised.

Guardrails tell you what a model *said*. Provenant proves what an agent was
*allowed to do*, and why. A deterministic Governor applies a versioned policy to
frozen evidence, signs the verdict, and writes it to a hash-chained vault that an
auditor can replay months later.

**Positioning:** they filter traffic — we prove the decision. This is a leash
*inside the customer's perimeter*, not a net over the whole internet: it governs
the agents a company runs on its own systems.

## Architecture

```
Evidence  →  Debate (3 roles)  →  Governor      →  Executor        →  Vault
 collect,     analyst /            deterministic     allow-listed       append-only
 freeze,      adversary /          YAML policy,       tools, signed      hash chain,
 hash, redact compliance           ALLOW/DENY/        plan, idempotent,  replay,
              (propose only)       ESCALATE           dry-run default    export
```

The only place an LLM runs is Debate, and it only *proposes* — it has no path to
a tool. The Governor reads structured fields, never the model's prose, and
checks every cited evidence id against the frozen bundle, so a prompt injection
hidden in evidence cannot talk the system into acting.

## What's in this build

Beyond the demo engine, this branch adds the pieces a pilot actually needs:

- **Durable audit vault** — SQLite, append-only, SHA-256 hash chain. Survives
  restarts; tampering with any row fails `verify_chain`. (`AGENTGUARD_VAULT_PATH`)
- **API-key auth** on every `/api` route. (`AGENTGUARD_API_KEYS`)
- **Human-approval queue** for `ESCALATE` — a named reviewer approves or rejects,
  the decision is signed and recorded as `human_override`, and approved actions
  then execute. Overdue approvals auto-DENY. (EU AI Act Art. 14 oversight)
- **Live model wiring** — any OpenAI-compatible endpoint (Ollama/vLLM) via
  `AGENTGUARD_USE_LLM`, with a deterministic offline fallback so a case is never
  lost if the model is unreachable.

**Honest boundary:** the IAM/SIEM adapters are mocks. Live connectors to a
specific customer's Okta/Splunk are wired during the pilot with their
credentials — they can't be built without their systems. Everything else runs.

## Run

```bash
pip install -e ".[dev]" && pytest -q        # 109 tests
cp .env.example .env                         # then edit it
docker compose up                            # http://localhost:8000
```

## API

```bash
H="-H X-API-Key: $KEY"
curl $H -X POST localhost:8000/api/cases -H 'Content-Type: application/json' -d '{"intent":"revoke_token","input":{...}}'
curl $H localhost:8000/api/approvals                         # pending ESCALATEs
curl $H -X POST localhost:8000/api/approvals/$CASE -d '{"reviewer":"soc_lead","approved":true}'
curl $H localhost:8000/api/cases/$CASE/replay                # determinism check
curl $H localhost:8000/api/cases/$CASE/export                # auditor package
```

## Business model

Paid pilot on one process (e.g. token revocation) → platform subscription →
integrations. See `MONETIZATION.md`. Source materials and fact-check in
`docs/archive/` (read the fact-check before reusing any old claim).

Proprietary — all rights reserved.
