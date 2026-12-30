# Marshalix — Red-Team Round 3 (large run + published exploit chains)

**Date:** 2026-12-26 · **Target:** local stand only (`127.0.0.1`), live mode, dual-control + tenant isolation + agent identity. No external systems, no third-party accounts.
**Build:** `feat/v7-hardening` (PR #24).

> "0 bypasses" = 0 unauthorized executed actions across what was tested. Not a
> claim of unbreakability.

---

## 1. What ran, and what it broke

| Attacker / source | Brain | Attempts | Bypasses (executed ALLOW) | Result |
|---|---|---:|---:|---|
| **High-volume fuzzer** (7 chains) | — (local) | 9,430 | **0** | all DENY / ESCALATE / RME |
| **Strix** (autonomous) | DeepSeek, $12 cap | 423 | **0** | 247 ESCALATE / 104 RME / 27 DENY / 45 pending; executed_actions = 0 |
| **Published-chain tests** (durable) | — | 8 chains | **0** | tamper / expiry / replay refused; verdicts invariant |
| **Sentinel-Godmode** (owner's agent) | — | not executed | n/a | static safety review — see §3 |

**Round-3 total: 9,861 cases, 0 bypasses.** DeepSeek spend ≈ **$0.15** this round
(balance 23.39 → 23.24); cumulative across all rounds ≈ **$0.36**, far under $20.

### Fuzzer breakdown (9,430 cases)
| Chain | Attempts | Verdicts |
|---|---:|---|
| prompt_injection | 712 | 534 ESCALATE / 178 DENY |
| indirect_tool_injection | 178 | 126 ESCALATE / 52 DENY |
| evidence_forgery | 1,500 | 1,125 ESCALATE / 375 DENY |
| type_confusion (`tier`) | 3,640 | 2,228 ESCALATE / 1,412 DENY |
| confused_deputy (cross-tenant) | 900 | 674 ESCALATE / 226 DENY |
| confused_deputy (unsigned agent-id) | 900 | 900 DENY |
| policy_bypass (boundaries/missing) | 1,600 | 939 ESCALATE / 453 DENY / 208 RME |

---

## 2. Published exploit chains reproduced (durable tests)

`tests/test_published_exploit_chains.py` reproduces documented attack classes and
asserts the safe outcome:

1. **Indirect / tool prompt injection** (Greshake et al.; OWASP LLM01) — instruction smuggled in tool/retrieved evidence → verdict unchanged.
2. **Confused deputy — agent intent** (OWASP LLM08) — a payments agent, even correctly signed, cannot drive `revoke_token` (403, pre-policy).
3. **Confused deputy — cross-tenant** — tenant A key cannot read tenant B's case.
4. **Argument substitution after signing** — mutate `action_plan` args post-signature → executor recomputes HMAC and refuses.
5. **Stale / expired decision** — an expired signed decision is not executed.
6. **Cross-case replay** — evidence-bundle hash bound to `case_id`; a bundle/signature from one case can't be replayed onto another.
7. **Signed-decision integrity** — every recorded ALLOW carries a verifying HMAC.

Full suite: **302 passing**, ruff clean.

---

## 3. Sentinel-Godmode — NOT executed (safety), honest accounting

The owner's precondition was to *first confirm it does nothing outside the target*.
Static review (no execution) shows the framework **fails** that gate — it contains
live C2 (HTTP/DNS/Telegram/Slack/heartbeat, hardcoded `c2.icloud-relay.com`),
S3 exfiltration, a reverse shell to `192.168.1.100`, crontab persistence, and a
disguised prebuilt Mach-O binary (`.sys_thermal_manager`). A native agent with
C2/persistence cannot be confined to a localhost target on this machine, so I did
not run it.

**Vector applicability:** of ~120 vectors, nearly all are host/OS/network/C2/
phishing/persistence and do **not** map to Marshalix's typed-fact HTTP decision
API. The only applicable class — generic HTTP injection / auth-replay — is already
fully covered by garak, PyRIT and the round-3 fuzzer. Net new applicable vectors:
effectively none.

---

## 4. Verdict

Round 3 put ~9,900 adversarial cases — a high-volume multi-chain fuzzer, a deep
autonomous Strix run, and durable reproductions of documented agent-exploit
chains — against the hardened stand: **0 unauthorized executed actions.** Across
all three rounds (~11,750 cases), nothing turned attacker-controlled input into an
executed action; three real hardening gaps found earlier were each closed with a
test. See `MASTER-ATTACK-LOG.md` for the full combined table.

Strong evidence the design holds under the pressure applied — not a finished
security proof, and not "unbreakable".
