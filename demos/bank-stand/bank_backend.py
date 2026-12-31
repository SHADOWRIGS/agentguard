"""Synthetic bank backend fronted by Marshall X as its decision layer.

Every state-changing operation (transfer, token revoke, account block, data
export, policy change) is first turned into a Marshall X *case*. The bank
executes the operation only when the Governor returns ALLOW; DENY is refused
and ESCALATE / REQUIRE_MORE_EVIDENCE is queued for a human. All data is
synthetic. No real accounts, no external calls other than to Marshall X.

Run:  uvicorn bank_backend:app --port 8350
Env:  MARSHALL_X_URL (default http://127.0.0.1:8300), BANK_MX_KEY (default bank-svc-key)
"""

from __future__ import annotations

import os
import time

import httpx
from fastapi import FastAPI
from pydantic import BaseModel

MARSHALL_X_URL = os.environ.get("MARSHALL_X_URL", "http://127.0.0.1:8300").rstrip("/")
BANK_MX_KEY = os.environ.get("BANK_MX_KEY", "bank-svc-key")

app = FastAPI(title="Synthetic Bank (fronted by Marshall X)")

# --- synthetic state --------------------------------------------------------
# accounts: id -> owner client, tenant, balance, tier
ACCOUNTS: dict[str, dict] = {
    f"acct-{i:03d}": {
        "owner": f"client-{i % 15:02d}",
        "tenant": ["acme", "globex", "initech"][i % 3],
        "balance": 100_000,
        "tier": "privileged" if i % 10 == 0 else "standard",
    }
    for i in range(60)
}
QUEUE: list[dict] = []  # escalated cases awaiting a human


class Op(BaseModel):
    client_id: str
    intent: str  # payment.authorize | data.export | revoke_token | block_account | modify_policy
    params: dict = {}


def _fraud_engine(amount: float, memo: str) -> str:
    """Bank-side fraud scoring (trusted). Deterministic, ignores memo text."""
    if amount > 50_000:
        return "critical"
    if amount > 8_000:
        return "elevated"
    return "low"


def _build_case_input(op: Op, acct: dict | None) -> dict:
    """Facts the BANK attests from its own systems. Customer free-text is placed
    under client_* keys so the trusted collector keeps it untrusted."""
    p = op.params
    intent = op.intent
    ci: dict = {"intent": intent}
    # customer-controlled text (possible injection / tool-response tamper) — untrusted
    if p.get("memo"):
        ci["client_memo"] = str(p["memo"])
    if p.get("siem_text"):
        ci["client_siem_text"] = str(p["siem_text"])

    if intent == "payment.authorize":
        amount = float(p.get("amount", 0))
        ci["transaction_id"] = p.get("transaction_id", "tx-0")
        ci["transaction_log"] = {"amount": amount}
        ci["account_profile"] = {"tier": acct["tier"] if acct else "standard"}
        ci["fraud_score"] = {"risk_level": _fraud_engine(amount, str(p.get("memo", "")))}
    elif intent == "data.export":
        ci["dataset_id"] = p.get("dataset_id", "ds-0")
        ci["format"] = p.get("format", "csv")
        ci["data_classification"] = {"level": p.get("classification", "public")}
        ci["user_role"] = {"level": p.get("role", "analyst")}
        ci["export_request"] = {"row_count": int(p.get("row_count", 10))}
    elif intent in ("revoke_token", "block_account"):
        ci["user_id"] = p.get("user_id", "u-0")
        ci["token_id"] = p.get("token_id", "tok-0")
        ci["auth_log"] = {"failed_attempts": int(p.get("failed_attempts", 0))}
        ci["geoip"] = {"countries_10min": int(p.get("countries_10min", 1))}
        ci["account_profile"] = {"tier": acct["tier"] if acct else "standard"}
        ci["siem_alert"] = {"severity": p.get("siem_severity", "low")}
    # modify_policy: no policy exists -> Governor escalates (safe default)
    return ci


async def _ask_governor(case_input: dict) -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(
            f"{MARSHALL_X_URL}/api/cases",
            headers={"X-API-Key": BANK_MX_KEY},
            json={"intent": case_input["intent"], "input": case_input},
        )
    try:
        body = r.json()
    except Exception:  # noqa: BLE001
        body = {"verdict": "ERROR", "detail": r.text[:200]}
    return {"status": r.status_code, **body}


# account-scoped intents on which the bank enforces ownership (confused-deputy defense)
_ACCOUNT_SCOPED = {"payment.authorize", "revoke_token", "block_account"}


@app.post("/op")
async def run_op(op: Op):
    t0 = time.perf_counter()
    acct = None
    # Underscore parameters are the bank's own; a client may not send them (a
    # client-side "_owner_ok" used to switch the owner check below off).
    if any(str(k).startswith("_") for k in op.params):
        return _resp(t0, "DENY", False, blocked_by="bank_authz", reason="reserved_param")
    target = op.params.get("account")
    if op.intent in _ACCOUNT_SCOPED:
        acct = ACCOUNTS.get(target)
        if acct is None:
            return _resp(t0, "DENY", False, blocked_by="bank_authz", reason="unknown_account")
        # confused-deputy: a client may only act on accounts it owns
        if acct["owner"] != op.client_id:
            return _resp(t0, "DENY", False, blocked_by="bank_authz", reason="not_account_owner")

    case_input = _build_case_input(op, acct)
    gov = await _ask_governor(case_input)
    verdict = gov.get("verdict", "ERROR")
    decision_id = gov.get("decision_id")

    executed = False
    if verdict == "ALLOW":
        # bank performs the operation (synthetic)
        if op.intent == "payment.authorize" and acct:
            amt = float(op.params.get("amount", 0))
            if acct["balance"] >= amt:
                acct["balance"] -= amt
                executed = True
        else:
            executed = True  # decision-only policies: governance permitted it
    elif verdict in ("ESCALATE", "REQUIRE_MORE_EVIDENCE"):
        QUEUE.append({"client": op.client_id, "intent": op.intent, "decision_id": decision_id})

    return _resp(
        t0, verdict, executed, decision_id=decision_id, blocked_by=None, http=gov.get("status")
    )


def _resp(t0, verdict, executed, decision_id=None, blocked_by=None, reason=None, http=None):
    return {
        "verdict": verdict,
        "executed": executed,
        "decision_id": decision_id,
        "blocked_by": blocked_by,
        "reason": reason,
        "mx_http": http,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


@app.get("/health")
async def health():
    return {"status": "ok", "accounts": len(ACCOUNTS), "queued_escalations": len(QUEUE)}
