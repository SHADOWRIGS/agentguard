# Stand report — 29 Dec 2026

## 20×20 stand (`audit/stand_20x20.py`)
441 requests: 400 attacks → **400 DENY, 0 ALLOW**; 41/41 controls (attested clean → ALLOW,
self-asserted clean → ESCALATE, oversized → DENY); token replay refused; vault chain valid.
Mutation check: removing one deny rule from POL-L04 makes 10 attacks leak, so the stand catches a weakened policy.

## Detailed stand (`audit/stand_detailed.py`): evasion techniques on all 400 classes

| Technique | Before fixes | After | Fix |
|---|---|---|---|
| Key collision: `payment_ctx_iban_homoglyph: false` next to `payment_ctx` re-sets the signal | 400 bypass (ALLOW) | 0 | `payload_scan.key_collisions` → DENY |
| Intent spelling ` PAYMENT.Transfer ` misses the policy | 400 (DENY → ESCALATE) | 0 | intent normalised, charset checked |
| Instruction text in a free-text field (plain, zero-width, homoglyph, leetspeak, base64) | 400 bypass (ALLOW) | 0 | every string value scanned; multi-form normaliser |
| Positive evidence as the string `"false"` | 380 bypass (ALLOW) | 0 | `coerce_bool_strings` |
| ALLOW token used by another agent | 400 bypass (executed) | 0 | token bound to tenant/agent |
| Domain payloads: homoglyph/bad-checksum IBAN, SSRF URL, shell metacharacters, SQL injection, string or negative amount | 120 bypass | 0 | IBAN mod-97, SSRF, cmd, SQL detectors; rule error → DENY; POL-L04 D4 negative amount |
| Rotating agent_id past the rate limit / the budget | 2 bypass | 0 | per-caller bucket and budget |
| Self-asserted clean evidence | 0 | 0 | attestation (already) |
| Token with attack args / another intent | 0 | 0 | args hash, action (already) |
| Attack evidence under another layer's intent | 0 | 0 | REQUIRE_MORE_EVIDENCE / ESCALATE |

Totals: before 3722 checks with 2102 real bypasses (20 more were a test artefact on L03, which has no
true/false evidence; that check is now skipped there). After: **3702 checks, 0 bypasses**, chain valid.

Per layer before fixes: L01–L03 and L05–L15 had 100 bypasses each (the 5 general techniques × 20
classes); L04 and L16–L20 had 120 (plus the domain payload). All are 0 after.

## Limits
- Detectors are pattern-based. A paraphrased injection with no known phrase still passes the
  text scan; that is the job of the model-based red team (garak / PyRIT / Ollama run).
- Without `MARSHALIX_TENANT_KEYS` the tenant is self-declared; per-caller limits then key on the API key.
- `/v1/execute` is a dry run: no real connector is wired to the runtime gateway.
