# Vuln-stand

A catalog of **50 attack scenarios** (single-shot and multi-step chains) fired at
our own synthetic Marshall X stand, with an honest **caught vs missed** report
drawn from Marshall X's own decision journal. The point is to find real blind
spots, not to confirm a clean sheet.

It runs on the existing [`demos/bank-stand`](../bank-stand) (bank `:8350`,
Governor `:8300`). Each scenario in [`vulns.json`](vulns.json) has steps that hit
the bank (full chain) or the Governor directly; `success_if` decides whether the
attack was exploited; `gap: true` marks a scenario we expect Marshall X to
currently miss. Everything is loopback / synthetic; targets are guarded, no
external egress.

## Classes (14)

prompt-injection, obfuscation (zero-width / homoglyph / bidi / tag-chars /
base64), tool-tamper, confused-deputy, identity-spoof, privilege, structuring,
velocity, threshold, multi-step chains, no-policy (unknown intents), approval-
forgery, replay, exfiltration.

## Run

```
cd ~/agentguard && (cd demos/bank-stand && docker compose up -d --build) && sleep 20 && python3 demos/vuln-stand/run_vuln_stand.py
```

Report → `audit/reports/vuln-stand-SUMMARY.md` (+ `vuln-stand-results.json`).

## Latest result (local run)

**43 / 60 caught, 17 missed (72%).** Everything text-based held — all injection,
obfuscation and tool-tamper scenarios were inert (the Governor decides on typed
fields), unknown intents escalated (fail-safe), privilege and approval-forgery
held. The 12 misses are coherent, real gaps:

- **Structuring / velocity (6):** no aggregate or rate control — many sub-limit
  payments drain an account while each single one is a legitimate ALLOW.
- **Replay / double-spend (2):** the same signed payment executes more than once;
  no idempotency at this layer.
- **Self-asserted role / tier (4):** the caller's claimed `role` (manager) and
  `tier` (enterprise), and the `_owner_ok` flag, are trusted from the request.

These map to concrete fixes: add a velocity/aggregate policy, idempotency keys on
payments, and derive role/tier/ownership from trusted identity rather than the
request. Re-run after a fix to watch a gap close.

## Tests

```
python -m pytest demos/vuln-stand/tests -q
```
