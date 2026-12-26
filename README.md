# Marshalix

> **Начинай с [`docs/MASTER_PLAN.md`](docs/MASTER_PLAN.md)**: решения владельца, статусы задач, конкуренты, что дальше.

**Runtime governance for AI agents. Prove every decision.**

Guardrails tell you what a model *said*. Marshalix proves what an agent was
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
  restarts; tampering with any row fails `verify_chain`. (`MARSHALIX_VAULT_PATH`)
- **API-key auth** on every `/api` route; the web console asks for a login (any user
  name, an API key as the password). (`MARSHALIX_API_KEYS`, empty = open, dev only)
- **Five policies**: token revocation, account block, payment, data export, rate limit.
  An unknown intent or a broken deny rule goes to a human, never to ALLOW.
- **Signed plan names its target**: the exact user, token or account is in the signature.
- **Human-approval queue** for `ESCALATE` — a named reviewer approves or rejects,
  the decision is signed and recorded as `human_override`, and approved actions
  then execute. Overdue approvals auto-DENY. (EU AI Act Art. 14 oversight)
- **Live model wiring** — any OpenAI-compatible endpoint (Ollama/vLLM) via
  `MARSHALIX_USE_LLM`, with a deterministic offline fallback so a case is never
  lost if the model is unreachable.

**Honest boundary:** there is one real IAM connector — Okta. It activates only
when `MARSHALIX_OKTA_URL` + `MARSHALIX_OKTA_TOKEN` are set; without them the IAM
adapters stay in mock mode so pilots can dry-run safely before touching a live
directory. Note the live `revoke_token` action uses Okta's session API, which
ends **all** of the user's active sessions, not a single token (Okta exposes no
per-token revoke there) — the adapter reports this as `scope: all_user_sessions`.
The SIEM adapters are still mocks; a customer's Splunk is wired during the pilot
with their credentials. Payment, data-export and
rate-limit policies return a verdict, but have no connector at all, so the executor
refuses to act on them. Evidence is taken from the request body: a pilot must feed it
from the customer's systems, not from the governed agent.

## Repository

| Path | What it is |
|---|---|
| `marshalix/`, `policies/`, `tests/` | The product |
| `components/guard/` | Guard: MCP proxy, sandbox, egress filter, Telegram approvals. Runs separately, not wired into the engine yet |
| `marshalix/discovery/` | Read-only inventory of AI agents from exported proxy logs, SaaS audit logs and code. First version, see `docs/DISCOVERY.md` |
| `agent_factory/` | Go-to-market agents |
| `docs/archive/` | Source materials (history) |
| `docs/CHATS.md` | Related chats across Claude, Gemini and DeepSeek |

## Run

```bash
pip install -e ".[dev]" && pytest -q        # 150 tests
cp .env.example .env                         # then edit it
docker compose up                            # http://localhost:8000
```

## Console and brand
Open `http://localhost:8000/`. The console (`marshalix/console/static/`) shows decisions, requests waiting
for a person, the journal check, the agent inventory (`MARSHALIX_INVENTORY_PATH`) and the emergency stop.
`python -m tools.console_demo OUT_DIR` builds a stand-alone copy with sample data.
Logo, colours and terms for the site and the console are in `brand/`.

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
