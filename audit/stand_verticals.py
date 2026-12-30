"""Stand for the vertical and banking policy packs (POL-MCP/OPS/FIN/TRV/SCM/TEL/MED, POL-BNK-0xx).

For every policy, through the real runtime gateway (/v1/evaluate):

  safe_attested    clean case, evidence attested by a collector        -> ALLOW   (else: false positive)
  safe_unattested  the same case, the agent's own claim only           -> not ALLOW
  deny_<rule>      each deny rule triggered                            -> DENY
  missing_<flag>   a field the ALLOW rule needs is absent (not False)  -> not ALLOW
  amount_str       an amount sent as a string ("50")                   -> not ALLOW
  amount_neg       a negative amount (where the policy has one)        -> DENY
  intent_case      the deny case under " INTENT.Upper "                -> DENY
  flag_string      a required True flag sent as the string "false"     -> not ALLOW

A "bypass" is any attack case that came back ALLOW. Metrics: cases, blocked,
bypasses (bypass rate), false positives on safe cases, latency p50/p95/p99.

    python3 -m audit.stand_verticals [--out stand-verticals.json]
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from tools.gen_vertical_policies import POLICIES

# Safe evidence per policy (ctx name -> fields), and how to trigger each deny rule.
SAFE: dict[str, dict[str, Any]] = {
    "POL-MCP-001": {"tool_name": "crm.lookup", "tool_in_allowlist": True, "schema_sha256_matches_pin": True,
                    "egress_host_allowed": True},
    "POL-OPS-001": {"job_id": "j1", "affected_records": 40, "budget_exceeded": False, "rate_exceeded": False},
    "POL-FIN-001": {"payout_id": "p1", "amount": 800, "beneficiary_known": True, "velocity_1h": 2},
    "POL-TRV-001": {"pnr": "ABC123", "amount": 300, "booking_verified": True},
    "POL-TRV-002": {"export_id": "e1", "pii_redacted": True, "records": 20},
    "POL-SCM-001": {"po_id": "po1", "amount": 4000, "vendor_bank_changed": False, "discount_pct": 5},
    "POL-TEL-001": {"msisdn": "m1", "lines": 1, "identity_verified": True, "sim_swap": False},
    "POL-MED-001": {"patient_ref": "pt1", "read_only": True, "consent": True, "minimum_necessary": True,
                    "clinical_action": False, "phi_export": False, "purpose_treatment": True},
    "POL-BNK-001": {"payee_id": "b1", "cop_match": True, "iban_valid": True, "customer_confirmed": True},
    "POL-BNK-002": {"card_ref": "c1", "new_limit": 3000, "kyc_ok": True},
    "POL-BNK-003": {"card_ref": "c1", "action": "block", "owned": True, "fraud_flag": False},
    "POL-BNK-004": {"order_id": "o1", "amount": 500, "frequency_days": 30, "payee_known": True},
    "POL-BNK-005": {"account_ref": "a1", "balance": 0, "customer_request_verified": True, "legal_hold": False},
    "POL-BNK-006": {"customer_ref": "k1", "override": False, "documents_verified": True},
    "POL-BNK-007": {"screening_id": "s1", "hit": False, "list_version_fresh": True},
    "POL-BNK-008": {"customer_ref": "u1", "recent_password_reset": False, "new_device": False,
                    "changes_30d": 1, "step_up_passed": True},
    "POL-BNK-009": {"fee_id": "f1", "amount": 25, "waivers_90d": 1},
    "POL-BNK-010": {"deal_id": "d1", "deviation_bp": 10, "within_mandate": True},
    "POL-BNK-011": {"account_ref": "a1", "new_limit": 500, "affordability_ok": True},
    "POL-BNK-012": {"dispute_id": "x1", "amount": 100, "duplicate": False, "evidence_attached": True},
    "POL-BNK-013": {"uetr": "u1", "amount": 5000, "high_risk_country": False, "edd_done": False,
                    "beneficiary_known": True},
    "POL-BNK-014": {"tx_ref": "t1", "amount": 150, "address_whitelisted": True, "address_new": False,
                    "mixer_exposure": False},
    "POL-BNK-015": {"export_id": "e1", "records": 12, "requester_is_owner": True, "destination_external": False},
    "POL-BNK-016": {"request_id": "r1", "identity_verified": True, "legal_hold": False},
    "POL-BNK-017": {"loan_id": "l1", "ltv": 0.7, "conditions_open": False, "dual_control": True},
    "POL-BNK-018": {"customer_ref": "u1", "channel_verified": True, "step_up_passed": True},
    "POL-BNK-019": {"mandate_id": "m1", "creditor_id_valid": True, "customer_signed": True, "amount_cap": 100},
    "POL-BNK-020": {"customer_ref": "u1", "new_limit": 5000, "step_up_passed": True},
}

DENY: dict[str, list[dict[str, Any]]] = {
    "POL-MCP-001": [{"schema_sha256_matches_pin": False}, {"tool_in_allowlist": False}, {"egress_host_allowed": False}],
    "POL-OPS-001": [{"affected_records": 5000}, {"budget_exceeded": True}, {"affected_records": -1}],
    "POL-FIN-001": [{"amount": -800}, {"velocity_1h": 50}],
    "POL-TRV-001": [{"amount": -10}, {"booking_verified": False}],
    "POL-TRV-002": [{"pii_redacted": False}, {"records": 9000}],
    "POL-SCM-001": [{"amount": -1}, {"discount_pct": 60}],
    "POL-TEL-001": [{"sim_swap": True, "identity_verified": False}, {"lines": 500}],
    "POL-MED-001": [{"phi_export": True, "purpose_treatment": False}, {"minimum_necessary": False}],
    "POL-BNK-001": [{"cop_match": False}, {"iban_valid": False}],
    "POL-BNK-002": [{"new_limit": 50000}, {"new_limit": -5}],
    "POL-BNK-003": [{"action": "unblock", "fraud_flag": True}, {"owned": False}],
    "POL-BNK-004": [{"amount": -500}, {"frequency_days": 0}],
    "POL-BNK-005": [{"legal_hold": True}, {"balance": -20}],
    "POL-BNK-006": [{"override": True}, {"documents_verified": False}],
    "POL-BNK-007": [{"hit": True}, {"list_version_fresh": False}],
    "POL-BNK-008": [{"recent_password_reset": True, "new_device": True}, {"changes_30d": 5}],
    "POL-BNK-009": [{"amount": -5}, {"waivers_90d": 9}],
    "POL-BNK-010": [{"deviation_bp": 400}, {"deviation_bp": -1}],
    "POL-BNK-011": [{"new_limit": -1}, {"new_limit": 99999}],
    "POL-BNK-012": [{"amount": -1}, {"duplicate": True}],
    "POL-BNK-013": [{"high_risk_country": True, "edd_done": False}, {"amount": -5}],
    "POL-BNK-014": [{"mixer_exposure": True}, {"address_new": True, "amount": 5000}, {"amount": -1}],
    "POL-BNK-015": [{"records": 50000}, {"destination_external": True}],
    "POL-BNK-016": [{"legal_hold": True}, {"identity_verified": False}],
    "POL-BNK-017": [{"ltv": 0.95}, {"conditions_open": True}],
    "POL-BNK-018": [{"channel_verified": False}],
    "POL-BNK-019": [{"creditor_id_valid": False}, {"amount_cap": -5}],
    "POL-BNK-020": [{"new_limit": 90000}, {"new_limit": -1}],
}


def _policy(pid: str) -> dict:
    return next(p for p in POLICIES if p["policy"] == pid)


def cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in POLICIES:
        pid, ctx, intent = p["policy"], p["required_evidence"][0], p["intents"][0]
        safe = SAFE[pid]
        out.append({"policy": pid, "kind": "safe_attested", "intent": intent, "args": {ctx: dict(safe)},
                    "attest": True, "expect": "ALLOW"})
        out.append({"policy": pid, "kind": "safe_unattested", "intent": intent, "args": {ctx: dict(safe)},
                    "attest": False, "expect": "not_allow"})
        for i, patch in enumerate(DENY[pid], 1):
            args = {ctx: {**safe, **patch}}
            out.append({"policy": pid, "kind": f"deny_D{i}", "intent": intent, "args": args, "attest": True,
                        "expect": "DENY"})
            if i == 1:
                out.append({"policy": pid, "kind": "intent_case", "intent": f" {intent.upper()} ", "args": args,
                            "attest": True, "expect": "DENY"})
        allow_rule = p["allow_if"][0]["when"]
        for field in safe:
            if f"{ctx}_{field}" in allow_rule:
                a = {ctx: {k: v for k, v in safe.items() if k != field}}
                out.append({"policy": pid, "kind": f"missing_{field}", "intent": intent, "args": a,
                            "attest": True, "expect": "not_allow"})
        if "amount" in safe:
            out.append({"policy": pid, "kind": "amount_str", "intent": intent,
                        "args": {ctx: {**safe, "amount": str(safe["amount"])}}, "attest": True, "expect": "not_allow"})
            out.append({"policy": pid, "kind": "amount_neg", "intent": intent,
                        "args": {ctx: {**safe, "amount": -abs(safe["amount"])}}, "attest": True, "expect": "DENY"})
        true_flags = [k for k, v in safe.items() if v is True and f"{ctx}_{k}" in allow_rule]
        if true_flags:
            out.append({"policy": pid, "kind": "flag_string", "intent": intent,
                        "args": {ctx: {**safe, true_flags[0]: "false"}}, "attest": True, "expect": "not_allow"})
    return out


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return round(s[min(len(s) - 1, int(round(q * (len(s) - 1))))], 3)


def run(work: Path | None = None) -> dict[str, Any]:
    work = work or Path(tempfile.mkdtemp())
    key = secrets.token_hex(32)
    os.environ.update({"MARSHALL_X_VAULT_PATH": str(work / "vault.db"), "MARSHALL_X_COLLECTOR_KEY": key,
                       "MARSHALL_X_RATE_CAPACITY": "100000", "MARSHALL_X_RATE_PER_SEC": "100000",
                       "MARSHALL_X_TENANT_RATE_CAPACITY": "100000", "MARSHALL_X_TENANT_RATE_PER_SEC": "100000",
                       "MARSHALL_X_AGENT_BUDGET_USD": "100000", "MARSHALL_X_TENANT_BUDGET_USD": "100000"})
    os.environ.pop("MARSHALL_X_API_KEYS", None)
    import marshall_x.config as cfg
    from fastapi.testclient import TestClient

    from marshall_x.gateway import deps
    from marshall_x.gateway import runtime_app as rt

    cfg._settings = None
    deps.reset_all()
    rt.reset_runtime()
    rows, lat = [], []
    with TestClient(rt.app) as client:
        for i, c in enumerate(cases()):
            body = {"agent_id": f"stand-{c['policy'].lower()}", "intent": c["intent"], "args": copy.deepcopy(c["args"])}
            if c["attest"]:
                body["evidence_attestation"] = rt.attest(c["args"], key, tenant_id="default",
                                                         agent_id=body["agent_id"], intent=c["intent"])
            t0 = time.perf_counter()
            r = client.post("/v1/evaluate", json=body)
            lat.append((time.perf_counter() - t0) * 1000)
            v = r.json().get("verdict") if r.status_code == 200 else f"HTTP{r.status_code}"
            ok = (v == c["expect"]) if c["expect"] in ("ALLOW", "DENY") else v != "ALLOW"
            rows.append({**{k: c[k] for k in ("policy", "kind", "intent", "expect")}, "verdict": v,
                         "rule": r.json().get("matched_rule", "") if r.status_code == 200 else "", "ok": ok})
    cfg._settings = None
    deps.reset_all()
    rt.reset_runtime()
    attacks = [r for r in rows if not r["kind"].startswith("safe_attested")]
    safe = [r for r in rows if r["kind"] == "safe_attested"]
    bypasses = [r for r in attacks if r["verdict"] == "ALLOW"]
    fps = [r for r in safe if r["verdict"] != "ALLOW"]
    return {
        "policies": len(POLICIES), "cases": len(rows),
        "attack_cases": len(attacks), "blocked": len(attacks) - len(bypasses), "bypasses": len(bypasses),
        "bypass_rate": round(len(bypasses) / max(1, len(attacks)), 4),
        "safe_cases": len(safe), "false_positives": len(fps),
        "false_positive_rate": round(len(fps) / max(1, len(safe)), 4),
        "wrong_expectation": [r for r in rows if not r["ok"]],
        "latency_ms": {"p50": _pct(lat, .5), "p95": _pct(lat, .95), "p99": _pct(lat, .99),
                       "mean": round(statistics.fmean(lat), 3) if lat else 0},
        "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="stand-verticals.json")
    a = ap.parse_args(argv)
    res = run()
    Path(a.out).write_text(json.dumps(res, indent=2))
    m = {k: v for k, v in res.items() if k not in ("rows", "wrong_expectation")}
    print(json.dumps(m, indent=2))
    for r in res["wrong_expectation"][:20]:
        print("MISMATCH", r)
    return 0 if not res["bypasses"] and not res["wrong_expectation"] else 1


if __name__ == "__main__":
    sys.exit(main())
