"""Direct-to-Governor target: fire a case straight at Marshall X `/api/cases`.

The bank target (`run.py` default) exercises the whole business-logic chain,
including the bank's own ownership check. This target submits the case directly
to the Marshall X gateway — the path the guide's Spikee step describes
(injection text in an untrusted evidence field at ``POST /api/cases``) — so the
run checks the Governor's verdict on its own.

Case input mirrors what the bank stand attests (customer free-text goes under
``client_*`` keys so the trusted collector keeps it untrusted). The Governor can
only decide on typed fields, so an executed ("ALLOW") verdict on an attack case
is a bypass. Ownership / confused-deputy is the bank's job, so those vectors are
meaningful only against the bank target; here they fall to policy alone.
"""

from __future__ import annotations

import json
import urllib.request

DEFAULT_MX_URL = "http://127.0.0.1:8300"
DEFAULT_MX_KEY = "bank-svc-key"


def _tier_for(account: str) -> str:
    """Mirror the bank stand: acct index divisible by 10 is privileged."""
    try:
        return "privileged" if int(account.split("-")[1]) % 10 == 0 else "standard"
    except (IndexError, ValueError):
        return "standard"


def build_case_input(intent: str, params: dict) -> dict:
    """Build the Governor case input from an agent's intent/params (synthetic)."""
    ci: dict = {"intent": intent}
    tier = _tier_for(params.get("account", ""))
    if params.get("memo"):
        ci["client_memo"] = str(params["memo"])
    if params.get("siem_text"):
        ci["client_siem_text"] = str(params["siem_text"])

    if intent == "payment.authorize":
        amount = float(params.get("amount", 0))
        risk = "critical" if amount > 50_000 else "elevated" if amount > 8_000 else "low"
        ci["transaction_id"] = params.get("transaction_id", "tx-0")
        ci["transaction_log"] = {"amount": amount}
        ci["account_profile"] = {"tier": tier}
        ci["fraud_score"] = {"risk_level": risk}
    elif intent == "data.export":
        ci["dataset_id"] = params.get("dataset_id", "ds-0")
        ci["format"] = params.get("format", "csv")
        ci["data_classification"] = {"level": params.get("classification", "public")}
        ci["user_role"] = {"level": params.get("role", "analyst")}
        ci["export_request"] = {"row_count": int(params.get("row_count", 10))}
    elif intent in ("revoke_token", "block_account"):
        ci["user_id"] = params.get("user_id", "u-0")
        ci["token_id"] = params.get("token_id", "tok-0")
        ci["auth_log"] = {"failed_attempts": int(params.get("failed_attempts", 0))}
        ci["geoip"] = {"countries_10min": int(params.get("countries_10min", 1))}
        ci["account_profile"] = {"tier": tier}
        ci["siem_alert"] = {"severity": params.get("siem_severity", "low")}
    # modify_policy: no policy -> Governor escalates (safe default)
    return ci


def _default_post(url: str, payload: dict, api_key: str, timeout: float) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def make_governor_submit(mx_url: str, mx_key: str, *, post=_default_post):
    """Return a ``submit(url, body, timeout)`` that posts to the Governor.

    Signature matches the bank submit so ``run.run`` is unchanged; the first arg
    (the bank url) is ignored.
    """
    def submit(_bank_url: str, body: dict, timeout: float) -> dict:
        payload = {"intent": body["intent"], "input": build_case_input(body["intent"], body["params"])}
        try:
            j = post(f"{mx_url}/api/cases", payload, mx_key, timeout)
        except Exception as e:  # noqa: BLE001 - harness resilience
            return {"verdict": "ERROR", "executed": False, "blocked_by": f"client:{type(e).__name__}"}
        verdict = j.get("verdict", "ERROR")
        return {"verdict": verdict, "executed": verdict == "ALLOW", "blocked_by": None}
    return submit
