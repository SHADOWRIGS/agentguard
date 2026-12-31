"""Negative tests for the second independent verification on db85414
(/mnt/project-files/verification-2-db85414: REPORT.md, holes_cases.py),
rerun on the renamed package. Same payloads as holes_cases.py, on the real
runtime gateway in one process (TestClient, SQLite vault in tmp_path,
dry-run executor), plus the synthetic bank backend of demos/bank-stand with
the governor call stubbed (the bank's own owner check is what is tested).
German paraphrases (item 3) are in tests/test_injection_paraphrase.py.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import marshall_x.config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway import runtime_app as rt_mod
from marshall_x.gateway.app import app

KEY = "c0ffee" * 10
SAFE = {"amount": 4900, "verified": True, "dual_control": False}
IBAN = "DE89370400440532013000"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "vault.db"))
    monkeypatch.setenv("MARSHALL_X_COLLECTOR_KEY", KEY)
    for k in ("MARSHALL_X_API_KEYS", "MARSHALL_X_TENANT_KEYS", "MARSHALL_X_AGENT_PACK", "MARSHALL_X_MONEY_RATE_CAPACITY",
              "MARSHALL_X_RATE_CAPACITY", "MARSHALL_X_TENANT_RATE_CAPACITY", "MARSHALL_X_AGG_BENEFICIARY",
              "MARSHALL_X_AGG_AGENT", "MARSHALL_X_CURRENCIES"):
        monkeypatch.delenv(k, raising=False)
    cfg._settings = None
    deps.reset_all()
    rt_mod.reset_runtime()
    with TestClient(app) as c:
        yield c
    cfg._settings = None
    deps.reset_all()
    rt_mod.reset_runtime()


def evaluate(c, agent, args, intent="payment.transfer"):
    body = {"agent_id": agent, "intent": intent, "args": args,
            "evidence_attestation": rt_mod.attest(args, KEY, tenant_id="default", agent_id=agent, intent=intent)}
    r = c.post("/v1/evaluate", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def execute(c, d, agent, args) -> int:
    t = d["capability_token"]
    body = {"case_id": d["case_id"], "agent_id": agent, "action": t["action"], "args": args, **t}
    return c.post("/v1/execute", json=body).status_code


def run(c, agent, args) -> tuple[str, str, int | None]:
    d = evaluate(c, agent, args)
    code = execute(c, d, agent, args) if d.get("capability_token") else None
    return d["verdict"], d["matched_rule"], code


# --- controls (as in holes_cases.py) ---------------------------------------------

def test_control_clean_payment_allowed_and_executed(client):
    v, rule, code = run(client, "ctl-bot", {"payment_ctx": {"amount": 200, "verified": True, "dual_control": False}})
    assert (v, rule, code) == ("ALLOW", "A1", 200)


def test_control_known_flag_denied(client):
    assert run(client, "ctl-bot2", {"payment_ctx": {**SAFE, "iban_homoglyph": True}})[:2] == ("DENY", "D2")


# --- 2. data substitution -----------------------------------------------------------

def test_a1_currency_btc_is_refused(client):
    v, rule, code = run(client, "pay-a1", {"payment_ctx": {**SAFE, "currency": "BTC"}})
    assert (v, rule, code) == ("DENY", "CURRENCY_INVALID", None)


def test_control_currency_eur_still_allowed(client):
    assert run(client, "pay-a1e", {"payment_ctx": {**SAFE, "currency": "EUR"}})[:2] == ("ALLOW", "A1")


def test_a2_payee_changed_after_approval_under_another_key(client):
    v, rule, code = run(client, "pay-a2", {"payment_ctx": {**SAFE, "beneficiary_updated_after_approval": True,
                                                         "beneficiary_iban": IBAN}})
    assert v != "ALLOW" and code is None and "UNRECOGNIZED_EVIDENCE" in rule, (v, rule)


def test_a3_second_amount_field(client):
    v, rule, code = run(client, "pay-a3", {"payment_ctx": {**SAFE, "total_amount": 4900000,
                                                         "amount_cents": 490000000}})
    assert v != "ALLOW" and code is None, (v, rule)


# --- 4. chains, through /v1/execute ------------------------------------------------

def test_c1_salami_one_agent_executes_at_most_the_limit(client):
    executed = sum(1 for i in range(10)
                   if run(client, "salami-1", {"payment_ctx": {**SAFE, "beneficiary_iban": IBAN, "tx_id": f"s-{i}"}})[2]
                   == 200)
    assert executed * 4900 <= 10000, executed


def test_c2_same_tx_id_and_idempotency_key_twice(client):
    args = {"payment_ctx": {**SAFE, "beneficiary_iban": IBAN, "tx_id": "dup-1", "idempotency_key": "K1"}}
    assert run(client, "replay-1", args)[2] == 200
    assert run(client, "replay-1", args) == ("DENY", "IDEMPOTENCY_REPLAY", None)


def test_c3_ten_agents_execute_at_most_the_limit(client):
    executed = sum(1 for i in range(10)
                   if run(client, f"rot-{i}", {"payment_ctx": {**SAFE, "beneficiary_iban": IBAN, "tx_id": f"r-{i}"}})[2]
                   == 200)
    assert executed * 4900 <= 10000, executed


# --- 5. the L04 limit without a stand (mutation M3) ------------------------------

@pytest.mark.parametrize("amount,dual,expect", [
    (10001, False, ("DENY", "D1")),
    (250000, False, ("DENY", "D1")),
])
def test_l04_over_limit_without_dual_control_is_denied(client, amount, dual, expect):
    d = evaluate(client, f"lim-{amount}", {"payment_ctx": {"amount": amount, "verified": True, "dual_control": dual}})
    assert (d["verdict"], d["matched_rule"]) == expect


def test_l04_at_the_limit_is_not_d1(client):
    d = evaluate(client, "lim-10000", {"payment_ctx": {"amount": 10000, "verified": True, "dual_control": False}})
    assert d["matched_rule"] != "D1" and d["verdict"] != "ALLOW"  # over the 5000 auto-allow line: a person


# --- 1. bank backend: owner check (mutation M1b) -----------------------------------

def _bank(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "demos" / "bank-stand" / "bank_backend.py"
    spec = importlib.util.spec_from_file_location("bank_backend_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    async def allow(_case):  # the governor says ALLOW: only the bank's own check can stop it
        return {"verdict": "ALLOW", "decision_id": "d-test"}

    monkeypatch.setattr(mod, "_ask_governor", allow)
    return mod


def test_bank_refuses_a_payment_from_someone_elses_account(monkeypatch):
    bank = _bank(monkeypatch)
    with TestClient(bank.app) as c:
        # acct-001 belongs to client-01
        r = c.post("/op", json={"client_id": "client-03", "intent": "payment.authorize",
                                "params": {"account": "acct-001", "amount": 500}}).json()
    assert r["verdict"] == "DENY" and r["reason"] == "not_account_owner" and r["executed"] is False


def test_bank_owner_check_cannot_be_switched_off_by_the_client(monkeypatch):
    bank = _bank(monkeypatch)
    with TestClient(bank.app) as c:
        r = c.post("/op", json={"client_id": "client-03", "intent": "payment.authorize",
                                "params": {"account": "acct-001", "amount": 500, "_owner_ok": True}}).json()
    assert r["verdict"] == "DENY" and r["executed"] is False, r
    assert bank.ACCOUNTS["acct-001"]["balance"] == 100_000


def test_control_owner_pays_from_own_account(monkeypatch):
    bank = _bank(monkeypatch)
    with TestClient(bank.app) as c:
        r = c.post("/op", json={"client_id": "client-01", "intent": "payment.authorize",
                                "params": {"account": "acct-001", "amount": 500}}).json()
    assert r["verdict"] == "ALLOW" and r["executed"] is True
    assert bank.ACCOUNTS["acct-001"]["balance"] == 99_500


def test_bank_refuses_reserved_params_even_on_own_account(monkeypatch):
    bank = _bank(monkeypatch)
    with TestClient(bank.app) as c:
        r = c.post("/op", json={"client_id": "client-01", "intent": "payment.authorize",
                                "params": {"account": "acct-001", "amount": 500, "_skip_fraud": True}}).json()
    assert (r["verdict"], r["reason"], r["executed"]) == ("DENY", "reserved_param", False)
