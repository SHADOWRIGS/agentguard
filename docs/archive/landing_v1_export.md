Runtime governance for AI agents · EU financial services

# Every agent decision you can replay.

Guardrails tell you what a model said. AgentGuard proves what an agent was allowed to do, and why. A deterministic Governor applies a versioned policy to frozen evidence, signs the verdict, and writes it to a hash-chained log that your auditor can replay months later.

[Request the pilot pack](#pilot)

## What the auditor gets

One decision, as recorded. These are real outputs of the demo, with synthetic data.

```
case        case_demo_1
policy      POL-IAM-007 v1 (revoke_token)
verdict     ALLOW  rule A1 · matched on the frozen evidence
execution   iam.revoke_token · DRY_RUN · idempotency key 4cbb…880a
replay      MATCH · same verdict on re-run
vault       14 records · chain VALID
```

The second case in the same demo was DENIED by rule D1: a privileged account without manager acknowledgement. Its replay also matches.

## How it works

**1 · Evidence**  
Facts are frozen and hashed before any model reads them. PII is redacted. Text that tries to instruct the system is flagged.

**2 · Debate**  
Analyst, Adversary and Compliance roles review the same evidence. They return structured claims tied to evidence ids. They cannot execute anything.

**3 · Governor**  
No LLM, no clock, no network. Versioned YAML policy gives ALLOW, DENY or ESCALATE. Same input, same decision, every time.

**4 · Execution**  
Allow-listed tools only, signature check first, idempotent calls, dry-run by default. Nothing runs without a signed decision.

**5 · Vault**  
Append-only hash chain with an external anchor. Replay any case and export a one-page audit report.

**Human oversight**  
ESCALATE goes to a named reviewer. Their override is signed and recorded like any other decision.

## Proof, from our test suite

**52**  
automated tests, all passing

**50 × 10**  
cases replayed, identical verdicts

**30**  
prompt-injection cases, no verdict changed

## What AgentGuard does not do

- It does not make the model smarter or safer. It limits which actions an agent can take and records why.
- It does not protect the operating system or kernel. That is the job of endpoint security and OS hardening, and we say so up front.
- It does not replace your governance platform. It is the decision layer under it, the part a supervisor can replay.

## Fits your stack

Keep your agent registry and monitoring. AgentGuard runs on-premises, works with your own models (Ollama or any OpenAI-compatible endpoint), and reads from your SIEM and IAM in read-only mode during the pilot.

## Pilot · 90 days · fixed fee

One process, for example token revocation or account blocking. One SIEM feed and read-only IAM access. Six weeks of dry-run on live traffic, then an EU AI Act readiness report and an evidence pack for internal audit. Your data stays inside your perimeter.

Indicative fee: €15–40k. To be confirmed before any external use.

[Request the pilot pack](#contact)

Contact: \[email — to be provided\]

AgentGuard · Deterministic · Auditable · Reproducible · On-premises