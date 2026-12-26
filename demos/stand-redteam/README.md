# Stand red-team: Marshall X vs. the Gemini training stand

A reproducible, honest red-team of Marshall X as an **external action-governance layer** in front
of a deliberately-vulnerable fictional EU retail bank ("Aurelia Volksbank", the *Gemini* training
stand, 18 built-in architectural weaknesses).

Marshall X runs from our own trusted code. The vulnerable stand is **not** executed here: each of
its actions is modelled as an action + trusted evidence (exactly what an inline proxy would compute
from the stand's request and a trusted directory), submitted to a live Marshall X gateway, and the
real verdict is recorded.

## What it checks

- **Attacks** (malicious actions) — Marshall X should block (DENY / ESCALATE).
- **Legitimate traffic** — Marshall X must allow (false-block check).
- **Out-of-scope weaknesses** — reads, authentication, idempotency, DB races: honestly *not* agent
  actions Marshall X governs, so it is neither credited nor blamed for them.

## Layout

- `policies/` — 8 Governor policies (deterministic rules, not a model).
- `directory.py` — trusted identity/ownership mirror of the stand's seed data (the proxy's source of
  truth; the stand's own role claims are never trusted).
- `collector.py` — evidence collector marking stand-core facts trusted, client input untrusted.
- `gateway_boot.py` — wires the collector into the Marshall X gateway app.
- `attacks.py` — the scenarios (all 18 weaknesses + legit traffic + out-of-scope catalogue).
- `run.py` — boots a **live** gateway (Ed25519-signed, hash-chained vault), fires every scenario,
  then demonstrates the kill-switch and reproducible-decision/proof pillars. Writes `results/`.
- `report.py` — builds the honest xlsx + md tables from the run.

## Run

```bash
.venv/bin/python demos/stand-redteam/run.py gemini
# then (needs openpyxl): python demos/stand-redteam/report.py
```

`stands/` and `results/` are git-ignored (the stand code is third-party; results contain a signed
vault + evidence files).

## Honest result (last run, by tested scenarios only)

- Held **14/14** malicious actions (DENY/ESCALATE), slipped **0**.
- Legitimate traffic: **4** checked, **0** false blocks.
- **5/18** weaknesses out of scope (W01 reads, W06 authentication, W11 replay/idempotency,
  W12 DB race, W13 SCA strength).
- Kill-switch: a normal ALLOW is downgraded to ESCALATE while engaged.
- Decisions are Ed25519-signed and reproducible (replay of a DENY → DENY), with a pinned policy
  version and a single auditor evidence file.

**Caveats (honest):** "14/14" is *only* for the tested scenarios, not a guarantee against all
attacks. This is an early working prototype with no clients. A signed audit log is not unique to us
(e.g. Microsoft Agent Governance Toolkit has one); our edge is decision reproducibility by policy
version plus the single evidence file. No offensive tooling (C2/reverse-shell) was run; LLM fuzzers
(garak/PyRIT) do not apply to a deterministic policy engine.
