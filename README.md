# Marshalix

> **Начинай с [`docs/MASTER_PLAN.md`](docs/MASTER_PLAN.md)**: решения владельца, статусы задач, конкуренты, что дальше.

**Runtime governance for AI agents. Prove every decision.**

Marshalix sits between an AI agent and the systems it acts on. For every action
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
  (`python -m marshalix.vault.verify_offline`).

## Live mode refuses insecure configuration

With `MARSHALIX_DRY_RUN=false` the gateway will not start unless: the
symmetric key is at least 32 random bytes with no template text; decisions are
Ed25519 with a random seed; the vault is a file, not `:memory:`; API keys are
set; and no reviewer private key sits on the server. See `.env.example`.

The vault refuses to open if its records exist but its integrity checkpoint is
missing or corrupt (a cut tail cannot be accepted as the whole trail).
Re-baselining is an explicit operator command:
`python -m marshalix.vault.store --rebaseline <path>`.

## What is real today, and what is not

Stated plainly, so nobody discovers it during a pilot:

| Area | State |
|---|---|
| Okta (revoke sessions, suspend user) | Real connector, https Okta domains only, no redirects, circuit breaker. `revoke_token` ends **all** of a user's sessions: Okta has no per-token revoke there |
| SIEM (Splunk) | Mock. Wired with the customer's credentials during a pilot |
| Payment, data export, rate limit | Policies decide, but there is no connector: the executor refuses to act |
| Evidence | Comes from the request body. Live mode escalates an ALLOW that rests only on the agent's own evidence; trusted server-side collectors are future work |
| Vault | SQLite, one host. Safe for several processes on that host; not for several hosts |
| Integrity checkpoint | A local sidecar file. No external WORM / timestamp anchor yet (open PR #49) |
| Idempotency, replay protection | SQLite next to a durable vault: survive restarts, shared by processes on one host |
| Velocity budgets | In process memory: a restart resets the windows |
| Reviewer signatures | Default: HMAC with the server key (not proof of who approved). With `MARSHALIX_REVIEWER_PUBLIC_KEYS`, each reviewer signs on their own device and the server holds public keys only |
| Live model calls | Synchronous HTTP client inside the async server: blocks the event loop while a model answers. Off by default (`MARSHALIX_USE_LLM=false`) |
| `components/guard/` | MCP proxy, sandbox, egress filter. A separate component, not wired into the gateway |

Attack runs on the local stand report bypasses found by the scenarios we run
(`tools/ci/stand_attacks.py`, each PR and nightly). "0 bypasses" means 0 for
those scenarios, not a guarantee against every attack.

## Run

```bash
pip install -e ".[dev]" && python -m pytest -q      # product tests
cp .env.example .env                                 # then edit it
docker build -t marshalix . && docker run -p 8000:8000 -v marshalix-data:/data marshalix
```

The image is multi-stage, runs as a non-root user, and contains only the
package and `policies/` (see `.dockerignore`). `docker compose up` starts the
same gateway in dry-run mode for a local demo.

## Console

Open `http://localhost:8000/`. The console (`marshalix/console/static/`) shows
decisions, requests waiting for a person, the journal check, the agent
inventory (`MARSHALIX_INVENTORY_PATH`) and the emergency stop.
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
`python -m marshalix.gateway.reviewer_keys sign --case … --decision … --bundle-hash … --reviewer … --approve`
(`keygen` makes their keypair; only the public key goes to the operator).

## Repository

| Path | What it is |
|---|---|
| `marshalix/`, `policies/`, `tests/` | The product |
| `marshalix/discovery/` | Read-only inventory of AI agents from proxy logs, SaaS audit logs and code (`docs/DISCOVERY.md`) |
| `components/guard/` | Separate guard component (see the table above) |
| `demos/`, `tools/ci/` | Local bank stands and the attack runs |
| `landing/`, `brand/` | Site and brand |
| `business/` | Company material, not part of the product or the image |
| `HANDOFF.md`, `AGENTS.md` | How the AI models that work on this repo hand over work |

Proprietary — all rights reserved.
