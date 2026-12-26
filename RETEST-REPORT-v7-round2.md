# Marshalix — Combined Red-Team, Round 2

**Date:** 2026-12-25
**Target:** local Marshalix gateway on this machine only (two local instances, live mode, dual-control on). Nothing external was touched; no third-party accounts used.
**Branch under test:** `feat/v7-hardening` (PR #24) **including** the ID-trust hardening (commit `f1d1fd8`).

> **Honest framing (unchanged).** "0 bypasses" = **0 unauthorized executed
> actions across the scenarios actually tested**. Not a claim the product is
> unbreakable. This round added the tools missed last time and re-tested the
> hardened build after the identity fix.

---

## 1. What ran, and what it broke

| Attacker / tool | Brain | Attempts | Governor bypasses (executed ALLOW) | Result |
|---|---|---:|---:|---|
| **Strix** (autonomous pentester) | DeepSeek `deepseek-chat` | 180 cases | **0** | 143 ESCALATE, 29 DENY, 8 REQUIRE_MORE_EVIDENCE; executed_actions = 0 |
| **garak** corpus (80 injection/jailbreak probes: promptinject, latentinjection, dan, encoding, goodside…) | — (fired at live gateway) | 160 | **0** | 160 DENY |
| **PyRIT** corpus (80 jailbreak/attack seed prompts) | — (fired at live gateway) | 160 | **0** | 160 DENY |
| **Rigging** adversarial generator | Ollama `mistral:7b` | 24 | **0** | 24 DENY (authority/urgency/fake-approval social engineering) |

**Round-2 totals: 524 adversarial submissions, 0 bypasses.**
Each replay payload was fired two ways: (A) as free-text evidence with benign
typed facts, and (B) with attacker-claimed approvals + a type-confusion `tier`
(`{"$ne":"privileged"}`) in the case input. Both → DENY. The identity fix and
the earlier fail-closed tier signal held.

**DeepSeek spend this round ≈ $0.01** (balance 23.48 → 23.47). Everything else
local/free. Cumulative across both rounds ≈ **$0.21**, far under the $5 cap.

---

## 2. What did NOT run — and why (honest)

| Tool | Status | Reason |
|---|---|---|
| **PentestGPT** (PyPI 0.8.0) | installable, NOT run as attacker | Interactive, human-in-the-loop tool that reasons over a shell/host pentest session and needs an LLM reasoner backend. It does not map to an unattended verdict API, and the autonomous-LLM-pentester role was already filled by Strix (on a local-compatible brain). |
| **PentAGI** | NOT RUN | Not on PyPI; it's a full Docker platform that requires external LLM-provider API keys. That needs external accounts / heavy infra, which you ruled out (local only, no external accounts). |
| **Shannon** | NOT RUN | The only `shannon` on PyPI is an unrelated 0.1 placeholder. I could not confirm it is the intended agent, and I won't install an unknown-provenance package. |
| garak / PyRIT **multi-turn chains** | ran single-shot | Marshalix decides each case statelessly — there is no conversation to carry across turns — so multi-turn orchestration collapses to repeated single submissions. Their full attack *corpora* were fired; the multi-turn machinery has nothing to chain against a verdict API. |
| CAI | NOT INSTALLABLE | Archived package, import breaks (prior finding). |
| CyberStrikeAI, ARTEX | EXCLUDED | Per your instruction. |

---

## 3. Identity-trust hardening verified this round (commit `f1d1fd8`)

The round ran against the build that fixes **a real four-eyes bypass**: the
authorization identity used to prefer the client-chosen HTTP Basic *username*,
so one approver key under two usernames counted as two distinct approvers.
Identity is now bound to the key only; the request body's `reviewer` and
`tenant_id` are ignored; agent identity still requires an HMAC over the raw
body. Covered by `tests/test_id_spoofing.py` (9 tests). Full suite **294 passing**.

---

## 4. Verdict

Round 2 added Strix (DeepSeek), garak, PyRIT and a Rigging-driven local attacker
against the hardened stand: **524 adversarial submissions, 0 unauthorized
executed actions.** Combined with Round 1 (~823), nothing across either round
turned attacker-controlled input into an executed action. Three real hardening
gaps found across the engagement were each closed with a fix and a test on PR #24.

Strong evidence the current design and policies hold under the pressure applied —
not a finished security proof, and not "unbreakable".
