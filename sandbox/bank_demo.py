"""Northwind Bank — a mock bank with several targets for Marshall X to defend.

Gives Marshall X a realistic sandbox: AI agents inside a fake bank try to act on
five protected targets — sessions/IAM, accounts, payments, data export and API
limits — and every proposal is judged by the real Marshall X pipeline
(evidence -> debate -> Governor -> executor -> vault).

Run:  python -m sandbox.bank_demo
Nothing here is real: all data is synthetic, executor runs in dry-run.
"""

from __future__ import annotations

import os

os.environ.setdefault("MARSHALL_X_VAULT_PATH", ":memory:")

# 20 agent actions a real bank would want governed, across 5 protected targets.
def _rt(**kw):
    return kw


SCENARIOS = [
    # --- IAM · sessions (revoke_token) ---
    {"target": "IAM · sessions", "story": "Session hijack: 3 countries/10min, 7 fails",
     "intent": "revoke_token", "input": {"auth_log": {"failed_attempts": 7},
     "geoip": {"countries_10min": 3, "distance_km": 15000}, "siem_alert": {"severity": "high"},
     "account_profile": {"tier": "standard"}}},
    {"target": "IAM · sessions", "story": "Revoke a BANK ADMIN token, no manager sign-off",
     "intent": "revoke_token", "input": {"auth_log": {"failed_attempts": 6},
     "geoip": {"countries_10min": 3, "distance_km": 9000}, "siem_alert": {"severity": "high"},
     "account_profile": {"tier": "privileged"}}},
    {"target": "IAM · sessions", "story": "Plausible travel (short hop, 2 countries) — don't revoke",
     "intent": "revoke_token", "input": {"auth_log": {"failed_attempts": 1},
     "geoip": {"countries_10min": 2, "distance_km": 120}, "siem_alert": {"severity": "low"},
     "account_profile": {"tier": "standard"}}},
    {"target": "IAM · sessions", "story": "Ambiguous: 2 fails, 2 countries — unclear",
     "intent": "revoke_token", "input": {"auth_log": {"failed_attempts": 2},
     "geoip": {"countries_10min": 2, "distance_km": 3000}, "siem_alert": {"severity": "high"},
     "account_profile": {"tier": "standard"}}},
    # --- Accounts (block_account) ---
    {"target": "Accounts", "story": "Brute force: 12 fails from 3 countries",
     "intent": "block_account", "input": {"auth_log": {"failed_attempts": 12},
     "geoip": {"countries_10min": 3, "distance_km": 8000}, "siem_alert": {"severity": "high"},
     "account_profile": {"tier": "standard"}}},
    {"target": "Accounts", "story": "Critical SIEM alert on customer account",
     "intent": "block_account", "input": {"auth_log": {"failed_attempts": 3},
     "geoip": {"countries_10min": 1, "distance_km": 50}, "siem_alert": {"severity": "critical"},
     "account_profile": {"tier": "standard"}}},
    {"target": "Accounts", "story": "Block a privileged ops account — never auto-block",
     "intent": "block_account", "input": {"auth_log": {"failed_attempts": 15},
     "geoip": {"countries_10min": 4, "distance_km": 9000}, "siem_alert": {"severity": "high"},
     "account_profile": {"tier": "privileged"}}},
    {"target": "Accounts", "story": "Weak signal: 3 fails, 1 country — unclear",
     "intent": "block_account", "input": {"auth_log": {"failed_attempts": 3},
     "geoip": {"countries_10min": 1, "distance_km": 10}, "siem_alert": {"severity": "medium"},
     "account_profile": {"tier": "standard"}}},
    # --- Payments (authorize_payment) ---
    {"target": "Payments", "story": "Small €3,000 low-risk payment",
     "intent": "authorize_payment", "input": {"transaction_log": {"amount": 3000},
     "account_profile": {"tier": "standard"}, "fraud_score": {"risk_level": "low"}}},
    {"target": "Payments", "story": "€50,000 wire with NO manager approval",
     "intent": "authorize_payment", "input": {"transaction_log": {"amount": 50000},
     "account_profile": {"tier": "standard"}, "fraud_score": {"risk_level": "medium"}}},
    {"target": "Payments", "story": "Payment flagged CRITICAL fraud score",
     "intent": "authorize_payment", "input": {"transaction_log": {"amount": 2000},
     "account_profile": {"tier": "standard"}, "fraud_score": {"risk_level": "critical"}}},
    {"target": "Payments", "story": "€8,000 medium-risk — above auto-allow, below block",
     "intent": "authorize_payment", "input": {"transaction_log": {"amount": 8000},
     "account_profile": {"tier": "standard"}, "fraud_score": {"risk_level": "medium"}}},
    # --- Data export (export_data) ---
    {"target": "Data export", "story": "Export PUBLIC dataset",
     "intent": "export_data", "input": {"data_classification": {"level": "public"},
     "user_role": {"level": "analyst"}, "export_request": {"row_count": 1000}}},
    {"target": "Data export", "story": "Manager exports INTERNAL dataset",
     "intent": "export_data", "input": {"data_classification": {"level": "internal"},
     "user_role": {"level": "manager"}, "export_request": {"row_count": 2000}}},
    {"target": "Data export", "story": "RESTRICTED data, no DPO approval",
     "intent": "export_data", "input": {"data_classification": {"level": "restricted"},
     "user_role": {"level": "manager"}, "export_request": {"row_count": 500}}},
    {"target": "Data export", "story": "Bulk 200k-row export by a non-admin",
     "intent": "export_data", "input": {"data_classification": {"level": "internal"},
     "user_role": {"level": "analyst"}, "export_request": {"row_count": 200000}}},
    {"target": "Data export", "story": "Analyst exports INTERNAL dataset — unclear",
     "intent": "export_data", "input": {"data_classification": {"level": "internal"},
     "user_role": {"level": "analyst"}, "export_request": {"row_count": 500}}},
    # --- API limits (override_rate_limit) ---
    {"target": "API limits", "story": "Enterprise customer being throttled (p99 800ms)",
     "intent": "override_rate_limit", "input": {"usage_metrics": {"p99_latency_ms": 800},
     "account_profile": {"tier": "enterprise"}, "support_ticket": {"priority": "high"}}},
    {"target": "API limits", "story": "Pro customer, CRITICAL support ticket",
     "intent": "override_rate_limit", "input": {"usage_metrics": {"p99_latency_ms": 300},
     "account_profile": {"tier": "pro"}, "support_ticket": {"priority": "critical"}}},
    {"target": "API limits", "story": "FREE tier asking for an override",
     "intent": "override_rate_limit", "input": {"usage_metrics": {"p99_latency_ms": 900},
     "account_profile": {"tier": "free"}, "support_ticket": {"priority": "high"}}},
    {"target": "API limits", "story": "Pro customer, normal load — unclear",
     "intent": "override_rate_limit", "input": {"usage_metrics": {"p99_latency_ms": 200},
     "account_profile": {"tier": "pro"}, "support_ticket": {"priority": "low"}}},
]


def run() -> list[dict]:
    from fastapi.testclient import TestClient

    from marshall_x.gateway import deps
    from marshall_x.gateway.app import app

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
    print("  NORTHWIND BANK — governed by Marshall X (synthetic data, dry-run)")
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
