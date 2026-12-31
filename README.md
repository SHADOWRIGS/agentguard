# Marshall X

> **Начинай с [`docs/MASTER_PLAN.md`](docs/MASTER_PLAN.md)**: решения владельца, статусы задач, конкуренты, что дальше.

**Runtime governance for AI agents. Prove every decision.**

Marshall X sits between an AI agent and the systems it acts on. For every action
the agent asks for, a deterministic Governor applies a versioned policy to
frozen evidence, signs the verdict, and writes it to a hash-chained vault that
an auditor can check and replay later, offline.

It governs the agents a company runs on its own systems, inside its own
perimeter. It is not a network filter.

## How a request flows

```
Evidence  →  Debate (3 roles)  →  Governor        →  Guards        →  Executor          →  Vault
 collect,     analyst /            deterministic      tighten only:     allow-listed tools,  append-only
 freeze,      adversary /          YAML policy on     tool pins,        signed plan,         hash chain,
 hash, redact compliance           evidence only      delegation,       idempotent,          checkpoint,
              (advisory)           ALLOW / DENY /     amounts,          dry-run by default   replay, export
                                   STEER / CONFIRM /  velocity
                                   ESCALATE
```

- **The models only advise.** Debate output (scores, flags, claims, the
  "models disagree" signal) is recorded for the reviewer and never read by a
  policy rule. The policy loader refuses a rule that tries.
- **A human approves what the policy cannot.** `ESCALATE` waits in a queue; a
  named reviewer approves or rejects; deny rules are re-checked on the frozen
  evidence; intents can require two distinct approvers; overdue cases deny.
  Concurrent approvals of one case execute once.
- **Every decision is signed.** In live mode decisions are Ed25519-signed and
  can be checked offline with the public key
  (`python -m marshall_x.vault.verify_offline`).

## Live mode refuses insecure configuration

With `MARSHALL_X_DRY_RUN=false` the gateway will not start unless: the
symmetric key is at least 32 random bytes with no template text; decisions are
Ed25519 with a random seed; the vault is a file, not `:memory:`; API keys are
set; and no reviewer private key sits on the server. See `.env.example`.

The vault refuses to open if its records exist but its integrity checkpoint is
missing or corrupt (a cut tail cannot be accepted as the whole trail).
Re-baselining is an explicit operator command:
`python -m marshall_x.vault.store --rebaseline <path>`.

## What is real today, and what is not

Stated plainly, so nobody discovers it during a pilot. Full version:
[`docs/WHAT_IT_DOES.md`](docs/WHAT_IT_DOES.md); the category checklist is
[`docs/CAPABILITY_MAP.md`](docs/CAPABILITY_MAP.md).

| Area | State |
|---|---|
| Okta (revoke sessions, suspend user) | Real connector: https only, DNS-rebinding-safe pinned connection, no redirects, circuit breaker. `revoke_token` ends **all** of a user's sessions |
| Stripe, Adyen, ERP executors | Mock until keys are set; strict amounts, caps, provider idempotency keys, same network checks |
| SIEM (Splunk HEC, Sentinel, Elastic) | Formats, https, SSRF checks, PII redaction and retry are tested; no live SIEM was called |
| Copilot Studio, Agentforce, n8n, cloud discovery | Adapters tested against mocks |
| Evidence | ALLOW in live mode needs evidence attested by a trusted collector; otherwise it goes to a person |
| Vault | SQLite (one host) or Postgres (append-only role, per-tenant chain check). Ed25519 decisions, Merkle proofs, external anchors (S3 Object Lock, RFC 3161) |
| Reviewer signatures | Ed25519 or WebAuthn on the reviewer's own device when reviewer keys are set; otherwise HMAC with the server key (not proof of who approved) |
| Injection detector | Rules + a small local classifier. It can only send an action to a person, never allow one. Recall 0.88 on held-out templates, 0.7 on hand-written attacks |

### Measured (2026-12-30, `docs/METRICS.md`)

| Stand | Cases | Bypasses | False positives | p50 / p95 / p99 ms |
|---|---|---|---|---|
| 20×20 layer attacks | 400 | 0 | 0 of 41 | 2.89 / 3.44 / 4.26 |
| Detailed evasion | 3702 checks | 0 | — | — |
| Vertical and banking policies | 222 | 0 | 0 of 28 | 2.91 / 3.38 / 4.08 |

Governor alone: p99 0.18 ms. Policy export: 5300 cases, 0 disagreements with
real OPA 1.0 and Cedar. "0 bypasses" means 0 for the scenarios we run, not a
guarantee against every attack.

## Run

```bash
pip install -e ".[dev]" && python -m marshall_x.demo # end-to-end demo, one command
python -m pytest -q                                  # product tests
cp .env.example .env                                 # then edit it
docker build -t marshall-x . && docker run -p 8000:8000 -v marshall-x-data:/data marshall-x
```

The image is multi-stage, runs as a non-root user, and contains only the
package and `policies/` (see `.dockerignore`). `docker compose up` starts the
same gateway in dry-run mode for a local demo.

## Console

Open `http://localhost:8000/`. The console (`marshall_x/console/static/`) shows
decisions, requests waiting for a person, the journal check, the agent
inventory (`MARSHALL_X_INVENTORY_PATH`) and the emergency stop.
`python -m tools.console_demo OUT_DIR` builds a stand-alone copy with sample data.

## API

```bash
H="-H X-API-Key: $KEY"
curl $H -X POST localhost:8000/api/cases -H 'Content-Type: application/json' -d '{"intent":"revoke_token","input":{...}}'
curl $H localhost:8000/api/approvals                                  # waiting for a person
curl $H -X POST localhost:8000/api/approvals/$CASE -d '{"approved":true,"client_signature":"..."}'
curl $H -X POST localhost:8000/api/cases/$CASE/replay                 # determinism check
curl $H localhost:8000/api/cases/$CASE/export                         # auditor package
```

A reviewer signs on their own device with
`python -m marshall_x.gateway.reviewer_keys sign --case … --decision … --bundle-hash … --reviewer … --approve`
(`keygen` makes their keypair; only the public key goes to the operator).

## Repository

| Path | What it is |
|---|---|
| `marshall_x/`, `policies/`, `tests/` | The product |
| `marshall_x/discovery/` | Read-only inventory of AI agents from proxy logs, SaaS audit logs and code (`docs/DISCOVERY.md`) |
| `components/guard/` | MCP proxy, sandbox and egress filter (`marshall_x_guard`) |
| `sdk/typescript/` | TypeScript / Node SDK |
| `deploy/` | Helm chart, Prometheus alert rules |
| `demos/`, `tools/ci/` | Local bank stands and the attack runs |
| `landing/`, `brand/` | Site and brand |
| `business/` | Company material, not part of the product or the image |
| `HANDOFF.md`, `AGENTS.md` | How the AI models that work on this repo hand over work |

Proprietary — all rights reserved.
