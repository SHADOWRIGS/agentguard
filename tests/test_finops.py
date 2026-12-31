"""Cost / value intelligence from the vault."""

from marshall_x.finops import amount_at_stake
from tests.test_agent_control import DENY_PAY
from tests.test_runtime_gateway import SAFE_PAY, _eval, gw  # noqa: F401


def test_amount_at_stake():
    assert amount_at_stake({"payment_ctx": {"amount": 200}}) == 200.0
    assert amount_at_stake({"amount": float("nan")}) is None
    assert amount_at_stake({"x": {"amount": True}}) is None
    assert amount_at_stake({"a": {"amount": 5}, "amount": 9}) == 9.0


def test_report(gw, monkeypatch):  # noqa: F811
    monkeypatch.setenv("MARSHALL_X_VALUE_HOURLY_USD", "60")
    monkeypatch.setenv("MARSHALL_X_VALUE_MINUTES", "payment=10")
    for i in range(3):  # three different payments (the same one again is a possible duplicate)
        pay = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "memo": f"invoice {i}"}}
        _eval(gw, "payment.transfer", pay, estimated_cost_usd=0.02)
    _eval(gw, "payment.transfer", DENY_PAY, estimated_cost_usd=0.02)
    r = gw.get("/api/cost-value").json()
    row = r["by_intent"][0]
    assert row["calls"] == 4 and row["automated"] == 3 and row["denied"] == 1
    assert row["spend_usd"] == 0.08 and row["time_saved_hours"] == 0.5 and row["value_usd"] == 30.0
    assert row["blocked_exposure"] == 200.0 and row["value_to_spend"] == 375.0
    assert r["totals"]["value_usd"] == 30.0 and r["assumptions"]["hourly_usd"] == 60.0
