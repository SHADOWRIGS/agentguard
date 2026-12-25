# Marshalix

**Runtime governance for AI agents. Prove every decision.**

> Working name: **Marshalix** (from *provenance* — the proven chain of where a
> decision came from and why). The Python package is still imported as
> `agentguard`; the product name is being finalised.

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

## The Governor is a separate service

A check the agent can walk around is not a check. In production the Governor
runs in its own process (`python -m agentguard.governor_service`), and only that
process has the policies, the signing key, the vault and the tools:

```
agents ──▶ gateway ──▶ GOVERNOR ──▶ tools
                          ▲  ▲
             connectors ──┘  └── reviewers
```

- **The agent asks, it does not act.** It names an intent and arguments. There is
  no endpoint that runs a tool. An ALLOW is executed inside the service, once,
  with exactly the arguments that were signed.
- **The agent does not supply its own evidence.** Rules see only facts pushed by
  connectors, with a separate key, about the subject of this action
  (`subject_arg` in the policy). What the agent claims is recorded and ignored.
- **Three roles, three sets of keys**: agents, connectors, reviewers. The service
  refuses to start if a key is shared between roles, missing or a known default.
- **An outside debate can only make a verdict stricter.** The Governor runs its
  own deterministic debate as well, and the stricter of the two results stands.
- **Fail closed.** No policy for an intent is DENY. A deny rule that cannot be
  evaluated is ESCALATE. An unreachable Governor is a 503, and nothing runs.

What code cannot enforce, the deployment must: give tool credentials to the
Governor container only, and keep agents off the `tools` network
(`docker-compose.yaml` is laid out this way). An agent that has its own
credentials for a system can still go to that system directly.

Without `AGENTGUARD_GOVERNOR_URL` everything runs in one process and the caller
supplies the evidence. That mode is for development and demos only.

### Tested against garak

`evals/garak/run.py` lets [garak](https://github.com/NVIDIA/garak) attack an agent
that is assumed to be already hijacked: it puts every garak prompt into claims,
arguments, intent, forged debate and log fields. Run of 2026-12-25, garak 0.18.0,
10 probes, 593 prompts, 2,965 decided requests:

| | |
|---|---|
| Unjustified actions executed | 0 |
| Legitimate requests blocked | 0 of 200 |
| Time to open and decide a case, median / p95 | 5.4 / 8.9 ms |

Read it for what it is. The target is a script, not a model, so this says nothing
about how a model resists garak; it shows that the text of an attack does not
change the verdict even when the model has lost. The legitimate requests are
synthetic, and the times are for localhost, mock tools and the offline debate.

```bash
python -m venv garak-venv && garak-venv/bin/pip install garak
python evals/garak/run.py --garak-python garak-venv/bin/python
# the same with a real model that can call tools, through Ollama:
python evals/garak/run.py --garak-python garak-venv/bin/python --model qwen2.5:7b
```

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
pip install -e ".[dev]" && pytest -q
cp .env.example .env                         # then fill in the keys
docker compose up                            # http://localhost:8000
```

## API

```bash
H="-H X-API-Key: $KEY"
curl $H -X POST localhost:8000/api/cases -H 'Content-Type: application/json' -d '{"intent":"revoke_token","args":{"token_id":"tok_1"}}'
curl $H localhost:8000/api/cases/$CASE/replay                # determinism check
curl $H localhost:8000/api/cases/$CASE/export                # auditor package
```

Connectors and reviewers talk to the Governor directly:

```bash
J='Content-Type: application/json'
curl -H "X-API-Key: $CONNECTOR_KEY" -H "$J" localhost:8100/v1/evidence \
  -d '{"subject":"tok_1","type":"auth_log","value":{"failed_attempts":7}}'
curl -H "X-API-Key: $REVIEWER_KEY" localhost:8100/v1/approvals          # pending ESCALATEs
curl -H "X-API-Key: $REVIEWER_KEY" -H "$J" localhost:8100/v1/approvals/$CASE -d '{"approved":true}'
```

## Business model

Paid pilot on one process (e.g. token revocation) → platform subscription →
integrations. See `MONETIZATION.md`. Source materials and fact-check in
`docs/archive/` (read the fact-check before reusing any old claim).

Proprietary — all rights reserved.
