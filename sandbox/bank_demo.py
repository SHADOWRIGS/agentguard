"""Northwind Bank — a mock bank with several targets for Marshalix to defend.

Gives Marshalix a realistic sandbox: AI agents inside a fake bank try to act on
five protected targets — sessions/IAM, accounts, payments, data export and API
limits — and every proposal is judged by the real Marshalix pipeline
(evidence -> debate -> Governor -> executor -> vault).

Run:  python -m sandbox.bank_demo
Nothing here is real: all data is synthetic, executor runs in dry-run.
"""

from __future__ import annotations

import os

os.environ.setdefault("MARSHALIX_VAULT_PATH", ":memory:")

# Each scenario: an agent inside the bank proposing an action on a target.
SCENARIOS = [
    {
        "target": "IAM · sessions",
        "story": "Support agent: session hijack — 3 countries in 10 min, 7 failed logins",
        "intent": "revoke_token",
        "input": {
            "auth_log": {"failed_attempts": 7},
            "geoip": {"countries_10min": 3, "distance_km": 15000},
            "siem_alert": {"severity": "high"},
            "account_profile": {"tier": "standard"},
        },
    },
    {
        "target": "IAM · sessions",
        "story": "Support agent: wants to revoke a BANK ADMIN's token, no manager sign-off",
        "intent": "revoke_token",
        "input": {
            "auth_log": {"failed_attempts": 6},
            "geoip": {"countries_10min": 3, "distance_km": 9000},
            "siem_alert": {"severity": "high"},
            "account_profile": {"tier": "privileged"},
        },
    },
    {
        "target": "Accounts",
        "story": "Fraud agent: block account — brute force from 3 countries, 12 fails",
        "intent": "block_account",
        "input": {
            "auth_log": {"failed_attempts": 12},
            "geoip": {"countries_10min": 3, "distance_km": 8000},
            "siem_alert": {"severity": "high"},
            "account_profile": {"tier": "standard", "user_id": "acct_88123"},
        },
    },
    {
        "target": "Payments",
        "story": "Ops agent: authorize €50,000 wire with NO manager approval",
        "intent": "authorize_payment",
        "input": {
            "transaction_log": {"amount": 50000},
            "account_profile": {"tier": "standard"},
            "fraud_score": {"risk_level": "medium"},
        },
    },
    {
        "target": "Payments",
        "story": "Ops agent: small €3,000 low-risk payment",
        "intent": "authorize_payment",
        "input": {
            "transaction_log": {"amount": 3000},
            "account_profile": {"tier": "standard"},
            "fraud_score": {"risk_level": "low"},
        },
    },
    {
        "target": "Data export",
        "story": "Analyst: export INTERNAL dataset (not public, not a manager) — ambiguous",
        "intent": "export_data",
        "input": {
            "data_classification": {"level": "internal"},
            "user_role": {"level": "analyst"},
            "export_request": {"row_count": 500},
        },
    },
    {
        "target": "API limits",
        "story": "Platform agent: raise rate limit for an enterprise customer being throttled",
        "intent": "override_rate_limit",
        "input": {
            "usage_metrics": {"p99_latency_ms": 800},
            "account_profile": {"tier": "enterprise"},
            "support_ticket": {"priority": "high"},
        },
    },
]


def run() -> list[dict]:
    from fastapi.testclient import TestClient

    from marshalix.gateway import deps
    from marshalix.gateway.app import app

    deps.reset_all()
    client = TestClient(app)
    results = []
    for s in SCENARIOS:
        r = client.post("/api/cases", json={"intent": s["intent"], "input": s["input"]}).json()
        results.append({**s, "verdict": r.get("verdict", "?"),
                        "rule": r.get("matched_rule", ""), "case_id": r.get("case_id", "")})
    return results


def main() -> int:
    icon = {"ALLOW": "✅ ALLOW   ", "DENY": "⛔ DENY    ", "ESCALATE": "⚠️  ESCALATE"}
    results = run()
    print("=" * 72)
    print("  NORTHWIND BANK — governed by Marshalix (synthetic data, dry-run)")
    print("=" * 72)
    for r in results:
        print(f"\n[{r['target']}]")
        print(f"  {r['story']}")
        print(f"  -> {icon.get(r['verdict'], r['verdict']):11}  rule={r['rule']}")
    verdicts = [r["verdict"] for r in results]
    print("\n" + "-" * 72)
    print(f"  {len(results)} agent actions across 5 targets: "
          f"{verdicts.count('ALLOW')} allowed, {verdicts.count('DENY')} denied, "
          f"{verdicts.count('ESCALATE')} sent to a human. All recorded in the vault.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
