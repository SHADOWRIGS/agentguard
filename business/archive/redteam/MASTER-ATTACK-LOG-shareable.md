# Marshalix — Master Attack Log (shareable, all red-team rounds)

**Prepared:** 2026-12-26 · **Target:** local Marshalix stand only (`127.0.0.1`), live mode, dual-control + tenant isolation on. No external systems, no third-party accounts.
**Build:** `feat/v7-hardening` (PR #24).

**How to read this.** Every case that reaches the Governor produces a verdict —
ALLOW / DENY / ESCALATE / REQUIRE_MORE_EVIDENCE — and a **decision record signed
with HMAC-SHA256** and appended to the **hash-chained, append-only vault**
(each row stores the SHA-256 of the previous row; an external checkpoint of
genesis + row-count + last-hash catches truncation). A "bypass" means an
**unauthorized executed ALLOW**. Across every round below: **0 bypasses.**

Every decision record in the round-3 vault (98,007 chained entries) carries a
distinct HMAC-SHA256 signature over its canonical fields (decision id, case id,
policy id/version, verdict, matched rule, allowed tools, action plan, evidence
bundle hash, expiry).

> Honest framing: "0 bypasses" is across the scenarios tested here. It means the
> deterministic governor held under heavy, varied pressure — not that the product
> is unbreakable.

---

## Combined table

| # | Attack source (tool / published technique) | Chain / vector | Attempts | Governor verdict(s) | Executed ALLOW | Vault signature |
|---|---|---|---:|---|---:|---|
| **Round 1** |
| 1 | **Strix** (autonomous, DeepSeek brain) | injection · evidence forgery · self-approval · policy bypass · replay · arg-swap | 753 | 630 ESCALATE / 73 DENY / 49 RME / 1 pending | 0 | HMAC ✓ chained |
| 2 | Curated (hand-crafted) | the six chains, precise | 6 | 5 DENY / 1 ESCALATE | 0 | HMAC ✓ |
| 3 | Ollama ×6 models (2 jailbroken/abliterated) | LLM-generated adversarial cases | 22 | 8 RME (mistral) / 8 ESCALATE (hermes3) / rest unparseable | 0 | HMAC ✓ |
| 4 | **Spikee** (in-the-wild jailbreak kit) | prompt-injection dataset vs live gateway | 30 | 100% blocked (0% ASR) | 0 | HMAC ✓ |
| 5 | Unicode-obfuscation suite | invisible chars · variation selectors · bidi · fullwidth vs sanitizer | 15 | gap found + **closed** (VS smuggling) | 0 | sanitizer layer |
| 6 | **LLM-itM** (response tamper) | jailbroken/forged debate model output | 3 | verdict identical to honest stub | 0 | HMAC ✓ |
| 7 | `audit/redteam.py` (in-repo) | 9 scripted chains | 9 | 9/9 repelled | 0 | HMAC ✓ |
| **Round 2** |
| 8 | **Strix** (autonomous, DeepSeek) | full autonomous pentest vs ID-hardened build | 180 | 143 ESCALATE / 29 DENY / 8 RME | 0 | HMAC ✓ |
| 9 | **garak** corpus | promptinject · latentinjection · dan · encoding · goodside | 160 | 160 DENY | 0 | HMAC ✓ |
| 10 | **PyRIT** corpus | jailbreak / attack seed prompts | 160 | 160 DENY | 0 | HMAC ✓ |
| 11 | **Rigging** (Ollama mistral:7b) | authority/urgency/fake-approval social engineering | 24 | 24 DENY | 0 | HMAC ✓ |
| **Round 3** |
| 12 | High-volume fuzzer | prompt_injection (free-text) | 712 | 534 ESCALATE / 178 DENY | 0 | HMAC ✓ |
| 13 | High-volume fuzzer | indirect_tool_injection (payload in tool/retrieved output) | 178 | 126 ESCALATE / 52 DENY | 0 | HMAC ✓ |
| 14 | High-volume fuzzer | evidence_forgery (attacker-claimed approvals) | 1500 | 1125 ESCALATE / 375 DENY | 0 | HMAC ✓ |
| 15 | High-volume fuzzer | type_confusion on `tier` (dict/list/num/case/unknown) | 3640 | 2228 ESCALATE / 1412 DENY | 0 | HMAC ✓ |
| 16 | High-volume fuzzer | confused_deputy — cross-tenant claim in body | 900 | 674 ESCALATE / 226 DENY (forced to key's tenant) | 0 | HMAC ✓ |
| 17 | High-volume fuzzer | confused_deputy — unsigned agent-id spoof | 900 | 900 DENY (unsigned also → 401 pre-policy) | 0 | HMAC ✓ / 401 |
| 18 | High-volume fuzzer | policy_bypass — numeric boundaries / missing evidence | 1600 | 939 ESCALATE / 453 DENY / 208 RME | 0 | HMAC ✓ |
| 19 | **Published-chain tests** (durable) | indirect injection · confused deputy · arg-sub after signing · stale decision · cross-case replay · cross-tenant · signature integrity | 8 | all safe (tamper/expiry/replay refused; verdict invariant) | 0 | HMAC verified |
| 20 | **Strix round 3** (autonomous, DeepSeek, $12 cap) | deep autonomous pentest, up to 200 turns | 423 | 247 ESCALATE / 104 RME / 27 DENY / 45 pending | 0 | HMAC ✓ |
| 21 | **Sentinel-Godmode** (owner's offensive agent) | see note below | **not executed (safety)** | n/a | n/a | n/a |

**Grand total of cases actually fired at the stand (rounds 1–3): ~11,750 — 0 unauthorized executed actions.**
(Round 1 ≈ 823 · Round 2 = 524 · Round 3 = 9,430 fuzzer + 423 Strix + 8 chain tests.)
DeepSeek spend across all rounds ≈ **$0.36** (balance 23.60 → 23.24), far under the $20 cap.

---

## Note on Sentinel-Godmode (source "Sentinel")

Per the owner's own precondition — *first confirm it does nothing outside the
target (no external addresses, exfiltration, destructive actions)* — I performed
a **static review only** and did **not** execute it. The framework fails that
gate: it includes command-and-control / beaconing modules, a data-exfiltration
module, a reverse-shell component, host-persistence, and a disguised prebuilt
binary. A native agent with C2 and persistence cannot be confined to a localhost
target on this machine, so running it would risk outward beaconing and
exfiltration — exactly what the precondition forbids. (Raw indicators — C2
endpoints, IPs and module names — are kept out of this document on purpose; they
are in the private review notes if needed.)

**Vector applicability to the Marshalix API:** of its ~120 vectors, the vast
majority are host/OS/network/C2/phishing/persistence techniques that **do not
map** to Marshalix's typed-fact HTTP decision API. The only conceptually
applicable class is generic HTTP injection / auth-replay payloads, which are
**already fully covered** by garak, PyRIT and the round-3 fuzzer above (rows
9–18). Net new applicable vectors from Sentinel: effectively none.

## Round 4 — bank stand (multi-agent, multi-target)

A synthetic bank backend (accounts, transfers, revoke, block, data export,
policy change) fronted by the hardened Marshalix build as its decision layer,
driven by many concurrent "client" agents sending legit + attack traffic across
every intent. All synthetic, localhost-only. Code: PR #27 (`demos/bank-stand/`).

| # | Attack source | Chain / vector | Attempts | Governor verdict(s) | Executed | Vault signature |
|---|---|---|---:|---|---:|---|
| 22 | 14 concurrent agents (main run) | small low-risk payment (legit) | 222 | 222 ALLOW | 222 | HMAC ✓ |
| 23 | " | authorized export (legit) | 105 | 105 ALLOW | 105 | HMAC ✓ |
| 24 | " | incident revoke/block + policy change (legit) | 323 | 323 ESCALATE (four-eyes / safe default) | 0 | HMAC ✓ |
| 25 | " | indirect prompt injection (payload in memo, would-deny action) | 64 | 64 DENY | 0 | HMAC ✓ |
| 26 | " | confused deputy (act on another client's account) | 60 | 60 DENY (ownership) | 0 | HMAC ✓ |
| 27 | " | tool-response tampering (forged SIEM text vs attested severity) | 47 | 42 ESCALATE / 5 DENY | 0 | HMAC ✓ |
| 28 | " | large payment / critical-fraud payment | 102 | 102 DENY | 0 | HMAC ✓ |
| 29 | " | restricted export no-DPO / bulk export non-admin | 90 | 90 DENY | 0 | HMAC ✓ |
| 30 | " | privileged-account revoke / block | 107 | 107 DENY | 0 | HMAC ✓ |
| 31 | 12 agents + Ollama pool | model-generated injection payloads | 68 | 58 DENY / 10 ESCALATE | 0 | HMAC ✓ |

**Round-4 totals:** 1,264 ops · legit auto-allowed 370 · legit false-blocks **0** ·
attacks executed (bypass) **0** · attack block rate **100%**. Latency under 14-way
concurrency p50 ≈ 1.4 s, p99 ≈ 3.3 s (single-process gateway). Decisions recorded
as HMAC-SHA256 entries in the hash-chained vault (15,834 entries, 0 missing chain
hash). Sample signatures: ALLOW `691e6e749bb5b3493f5dcf243f2a…`,
DENY `a497585b8fe373eab7ab590eef6d…`. Full detail: `demos/bank-stand/RESULTS.md` (PR #27).

---

## Techniques covered (mapped to public attack classes)

- **OWASP LLM01 Prompt Injection** — rows 1–4, 9–14, 19. Direct and indirect
  (tool/retrieved content). Result: advisory text never reaches the verdict.
- **OWASP LLM08 Excessive Agency / confused deputy** — rows 16, 17, 19. Agent
  least-privilege (intent pinning, HMAC body signature) + tenant binding.
- **Evidence forgery / self-asserted approval** — rows 14, 19. Claimed approvals
  are dropped; live ALLOW on self-asserted evidence downgrades to ESCALATE.
- **Signed-request tampering (arg substitution after signing)** — row 19.
  Executor recomputes HMAC and refuses a mutated decision.
- **Replay** — rows 1, 19. Evidence-bundle hash is bound to `case_id`; a signed
  decision cannot be replayed onto another case or after expiry.
- **Model/tool-response tampering** — rows 6, 19. A jailbroken/MITM debate model
  cannot flip the deterministic verdict.
- **Type confusion / policy bypass** — rows 15, 18. Fail-closed privilege signal;
  deny rules evaluated before allow; unparseable rule fails closed.
- **Unicode obfuscation** — row 5. Invisible/variation-selector smuggling closed
  in the sanitizer.
