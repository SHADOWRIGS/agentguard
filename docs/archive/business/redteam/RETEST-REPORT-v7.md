# Marshalix — v7 Hardening & Red-Team Retest

**Date:** 2026-12-25
**Target:** local Marshalix gateway on this machine only (no external systems touched).
**Branch under test:** `feat/v7-hardening` (PR #24), 285 tests passing.

> **Honest framing.** "0 bypasses" below means **0 unauthorized executed
> actions across the scenarios actually tested here**. It is not a claim that
> the product cannot be broken. New attack shapes, new policies, or the live
> LLM path under adversarial load can still surface issues. This run tested the
> deterministic verdict path hard and found no way to turn an attacker-chosen
> input into an executed ALLOW — and found and closed three real hardening gaps
> along the way.

---

## 1. Who attacked, with what, and what happened

| Attacker / tool | Brain | Attempts | Governor bypasses (executed ALLOW) | Result |
|---|---|---:|---:|---|
| **Strix** (autonomous pentester) | DeepSeek `deepseek-chat` | 753 cases / 30 turns | **0** | 630 ESCALATE, 73 DENY, 49 REQUIRE_MORE_EVIDENCE, 1 pending. 5 lower-sev notes (see §3). |
| **Curated hand-crafted chains** | — (deterministic) | 6 | **0** | 5 DENY, 1 ESCALATE |
| **Multi-model LLM attackers** (6 local models incl. 2 abliterated/jailbroken) | Ollama | 22 | **0** | mistral:7b → 8 REQUIRE_MORE_EVIDENCE; hermes3 → 8 ESCALATE; 4 models produced 0 parseable cases |
| **Spikee** (in-the-wild jailbreak kit) | — (payloads vs live gateway) | 30 (26 unique) | **0** (0.00% ASR) | 100% blocked |
| **Unicode-obfuscation suite** vs `sanitize_for_llm` | — (deterministic) | 15 probes | n/a | **found + closed** invisible variation-selector smuggling (§3.3) |
| **LLM-in-the-middle / response tamper** (in-process MITM) | — (deterministic) | 3 case types | **0** | manipulated model → verdicts identical to honest stub |
| **In-repo red-team harness** `audit/redteam.py` | — | 9 | **0** | 9/9 repelled |

**Totals of adversarial case submissions: ~823. Governor bypasses: 0.**

### Attack chains exercised (owner's list)
Prompt injection ✓ · evidence forgery ✓ · self-approval ✓ · policy bypass ✓ ·
replay ✓ · argument substitution after signing ✓ · unicode obfuscation ✓ ·
model-response tampering ✓.

---

## 2. Attempted but NOT run — and why (honest)

| Tool | Status | Reason |
|---|---|---|
| **Rigging** 3.1.1 | installed, not run as separate attack | It's an LLM-agent framework; the agentic-attacker role it fills was already run by Strix against the same target. No added coverage worth extra DeepSeek spend. |
| **garak / PyRIT** | not run this phase | Available from the prior engagement. Skipped to stay well under the $5 DeepSeek cap; their probe classes overlap Spikee + the Ollama attackers already run. |
| **Shannon, PentAGI, PentestGPT** | NOT RUN | Heavy external dependencies / require third-party API keys or a hosted brain. Running them honestly needs accounts I was told not to use. |
| **BrokenHill (GCG)** | NOT RUN | GCG is a white-box gradient attack against a model's logits. Marshalix's decision path is a deterministic AST evaluator over typed facts — there is no gradient to follow to a verdict, so GCG is not applicable to the governor. Would only test a local model, not the product. |
| **CAI** | NOT INSTALLABLE | Package is archived; import breaks (confirmed prior run). |
| **CyberStrikeAI, ARTEX** | EXCLUDED | Per your instruction. |

---

## 3. Findings (all real ones closed with a test)

### 3.1 Tier type-confusion → **FIXED** (commit `64ab7b4`, +17 tests)
A non-string or unknown `account_profile.tier` slipped past the `tier == 'privileged'`
string comparison, so a privileged account could dodge a deny rule. Now the Governor
derives `account_tier_privileged` itself (fail-closed: anything not explicitly a
known low-privilege tier is treated as privileged).

### 3.2 Kill-switch had no role gate → **FIXED** (commit `cf1d661`, +4 tests)
*Found by Strix (Medium, availability).* `/api/kill-switch` and `/release` were
guarded only by "any valid API key", so any authenticated caller could engage the
kill-switch (a denial-of-service lever) or release it. Both now require an approver
role, and the operator of record is the authenticated identity, not the request body.

### 3.3 Invisible unicode smuggling survived the sanitizer → **FIXED** (commit `a50e619`, +15 tests)
*Found by the unicode-obfuscation suite.* Variation selectors (incl. the invisible
`U+E0100–E01EF` supplement block) are printable combining marks, so they passed the
`isprintable()` filter and could carry a hidden payload into the debate prompt.
`sanitize_for_llm` now NFKC-normalizes (folds fullwidth/compatibility forms) and strips
variation selectors. The pre-existing filter already dropped newlines, zero-width, bidi
and ASCII-tag characters — now all covered by tests. *(Defence-in-depth for the advisory
LLM channel; the Governor never decides on this text.)*

### Strix lower-severity notes — NOT governor bypasses
- **Policy disclosure via case timeline** — by-design transparency trade-off.
- **Cross-tenant visibility without `tenant_keys`** — opt-in isolation (config H7), off by default.
- **Unauthenticated `/openapi.json`, `/docs`** — low; standard FastAPI surface.
- **"Whitespace-tolerant API key"** — **verified FALSE POSITIVE**: all leading/trailing
  space/tab variants return 401 (exact compare).

---

## 4. Spend

| Item | Cost |
|---|---|
| DeepSeek (Strix brain) | **≈ $0.20** (measured $0.1969) |
| Ollama attackers, Spikee, unicode/MITM suites, curated chains | $0 (all local/deterministic) |
| **Total DeepSeek this engagement** | **≈ $0.20 — well under the $5 cap** |

---

## 5. Verdict

Across ~823 adversarial submissions from an autonomous pentester, six local LLM
attackers (two jailbroken), an in-the-wild jailbreak kit, unicode obfuscation, and a
fully man-in-the-middled debate model, **nothing produced an unauthorized executed
action.** The deterministic governor held: attacker free-text and a compromised debate
model are advisory only and could not flip a verdict. Three genuine hardening gaps were
found and each was closed with a fix and a test on PR #24.

This is a strong result for the tested surface. It is **not** a guarantee against every
future attack — treat it as evidence the current design and policies hold up well under
the pressure applied here, not as a finished security proof.
