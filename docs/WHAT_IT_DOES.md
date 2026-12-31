# What Marshall X does, and what it does not

## One command

```bash
pip install -e ".[dev]" && python -m marshall_x.demo
```

Runs a real gateway on localhost and five scenarios end to end: an attested
safe payment is allowed and executes once through a one-shot token, an
injection is denied, an unattested request goes to a person, a replayed token
is refused, a shadow-mode call is recorded without blocking. Then it checks
the vault chain and writes an export. `python -m marshall_x.demo --serve`
leaves the console open at `http://127.0.0.1:8000/`.

Tests: `python -m pytest -q` (927 passed, 9 skipped on 2026-12-30; the 9 need a
Postgres/Redis DSN or an `opa` binary). Stands: `python -m audit.metrics_report`.

## What it does

- Sits between an agent and the systems it acts on. Every tool call is a
  request to `/v1/evaluate`; only an ALLOW returns a capability token, and the
  call runs only with that token, once, with exactly the arguments that were
  approved.
- Decides with a deterministic YAML policy over evidence. Language models never
  decide: detectors can only send an action to a person.
- Signs every decision (Ed25519, key id) and writes it to a hash-chained vault
  that can be checked offline, anchored externally and exported as a signed
  evidence pack.
- Lets people stay in charge: escalation queue, four-eyes, WebAuthn approvals,
  per-agent modes (observe / guide / confirm / block), kill-switch, JIT rights.
- Integrates with LangChain/LangGraph, LlamaIndex, CrewAI, AutoGen,
  OpenAI/Anthropic tool calls, MCP (catalog and pinning), Python and TypeScript
  SDKs; exports policies to OPA/Rego and Cedar.

## What it does not do

- It does not filter chat text or harmful content in model answers.
- Its injection detector is a small local model: recall 0.88 on held-out
  templates but 0.7 on hand-written attacks and 0.46 on Lakera's indirect
  (summarization) set. It is a signal, not a guarantee.
- Copilot Studio, Agentforce, n8n, cloud discovery and SIEM delivery are
  adapters tested against mocks; Stripe, Adyen and ERP executors run as mocks
  until a customer sets keys. Okta is a real connector.
- The vault on SQLite is one host. For several hosts use the Postgres backend
  (tested on Postgres 16: chain stays valid under 32 writers, p99 71 ms there).
- Without an external anchor, someone with full access to the host can rebuild
  the chain. Configure S3 Object Lock or an RFC 3161 TSA for that guarantee.
- "0 bypasses" means 0 for the attack scenarios in our stands, not every attack.
- No SOC 2 or ISO certification.
