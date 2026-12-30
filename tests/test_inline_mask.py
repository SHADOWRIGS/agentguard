"""Inline transformation: PII masked before the call runs; token bound to the masked args."""

from __future__ import annotations

import httpx

from marshall_x.integrations.middleware import MarshallXMiddleware
from tests.test_runtime_gateway import KEY, _eval, gw  # noqa: F401
from marshall_x.gateway import runtime_app as rt_mod

EMAIL = {"email_ctx": {"recipient_internal": True, "body": "Customer jane.doe@example.com, IBAN DE89370400440532013000"}}


def test_masking_off_by_default(gw):  # noqa: F811
    d = _eval(gw, "email.send", EMAIL)
    assert "transformed_args" not in d


def test_masked_args_and_token(gw, monkeypatch):  # noqa: F811
    from tests.test_runtime_gateway import SAFE_PAY
    args = {"payment_ctx": {**SAFE_PAY["payment_ctx"], "memo": "refund for jane.doe@example.com"}}
    monkeypatch.setenv("MARSHALL_X_MASK_INTENTS", "payment")
    d = _eval(gw, "payment.transfer", args)
    assert d["verdict"] == "ALLOW", d
    t = d["transformed_args"]
    assert "jane.doe@example.com" not in str(t) and d["masked"]
    body = {"case_id": d["case_id"], "agent_id": "bot-1", "action": "payment.transfer", **d["capability_token"]}
    # the original (unmasked) args no longer match the token
    assert gw.post("/v1/execute", json={**body, "args": args}).status_code == 403
    assert gw.post("/v1/execute", json={**body, "args": t}).status_code == 200


def test_middleware_runs_tool_with_masked_args(gw, monkeypatch):  # noqa: F811
    from tests.test_runtime_gateway import SAFE_PAY
    monkeypatch.setenv("MARSHALL_X_MASK_INTENTS", "payment")
    mw = MarshallXMiddleware("http://testserver", http_client=gw,
                             attestor=lambda a, **ctx: rt_mod.attest(a, KEY, **ctx))
    seen = {}

    @mw.wrap_tool("bot-1", "payment.transfer")
    def pay(payment_ctx):
        seen.update(payment_ctx)
        return "ok"

    assert pay(payment_ctx={**SAFE_PAY["payment_ctx"], "memo": "for jane.doe@example.com"}) == "ok"
    assert "jane.doe@example.com" not in seen["memo"]
