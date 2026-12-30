"""Stripe / Adyen / ERP execution adapters: validation, mock mode, no outbound
calls without config, SSRF refusal, provider idempotency key, breaker."""

import asyncio

import pytest

from marshall_x.executor.adapters import payments as P
from marshall_x.executor.engine import ADAPTER_REGISTRY, ExecutionEngine


def run(c):
    return asyncio.run(c)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ("MARSHALL_X_STRIPE_API_KEY", "MARSHALL_X_STRIPE_API_BASE", "MARSHALL_X_ADYEN_API_KEY",
              "MARSHALL_X_ADYEN_API_BASE", "MARSHALL_X_ERP_API_KEY", "MARSHALL_X_ERP_API_BASE",
              "MARSHALL_X_ERP_ALLOWED_HOSTS", "MARSHALL_X_PAYMENTS_MAX_MINOR"):
        monkeypatch.delenv(k, raising=False)

    async def boom(*a, **k):  # any real network call is a test failure
        raise AssertionError("network call without config")
    monkeypatch.setattr(P, "safe_request", boom)


def test_registered_and_allowlisted():
    eng = ExecutionEngine()
    for t in ("stripe_refund", "adyen_refund", "erp_create_po"):
        assert t in ADAPTER_REGISTRY and t in eng._adapters


@pytest.mark.parametrize("amount", [-500, 0, "500", 5.0, True, 10**9, None])
def test_bad_amounts_refused(amount):
    with pytest.raises(P.PaymentArgError):
        run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": amount, "currency": "EUR"}))


@pytest.mark.parametrize("cid", ["../x", "ch_1?expand=all", "a", "ch/1", "", 5])
def test_bad_ids_refused(cid):
    with pytest.raises(P.PaymentArgError):
        run(P.StripeRefundAdapter().simulate({"charge_id": cid, "amount": 100}))


def test_bad_currency_refused():
    with pytest.raises(P.PaymentArgError):
        run(P.AdyenRefundAdapter().call({"psp_reference": "PSP123", "merchant_account": "Shop1",
                                         "amount": 100, "currency": "XXX"}))


def test_cap_from_env(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_PAYMENTS_MAX_MINOR", "500")
    with pytest.raises(P.PaymentArgError):
        run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": 501}))
    assert run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": 500}))["backend"] == "mock"


def test_mock_modes():
    assert run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": 100}))["status"] == "refunded"
    assert run(P.AdyenRefundAdapter().call({"psp_reference": "PSP123", "merchant_account": "Shop1",
                                            "amount": 100}))["backend"] == "mock"
    assert run(P.ErpPurchaseOrderAdapter().call({"supplier_id": "SUP-1", "sku": "SKU-9", "quantity": 2,
                                                 "amount": 1000}))["status"] == "po_created"
    assert run(P.StripeRefundAdapter().simulate({"charge_id": "ch_123", "amount": 100}))["dry_run"]


def test_ssrf_base_url_refused(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_STRIPE_API_KEY", "sk_test_dummy")
    for base in ("http://api.stripe.com", "https://evil.example", "https://169.254.169.254",
                 "https://api.stripe.com.evil.example"):
        monkeypatch.setenv("MARSHALL_X_STRIPE_API_BASE", base)
        r = run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": 100}))
        assert r["status"] == "failed" and r["error"].startswith("unsafe_target")


def test_erp_needs_explicit_host_allowlist(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_ERP_API_KEY", "k")
    monkeypatch.setenv("MARSHALL_X_ERP_API_BASE", "https://erp.corp.example")
    # no allowed hosts -> stays mock, never calls out
    r = run(P.ErpPurchaseOrderAdapter().call({"supplier_id": "SUP-1", "sku": "SKU-9", "quantity": 1, "amount": 10}))
    assert r["backend"] == "mock"


def test_live_sends_idempotency_key(monkeypatch):
    seen = {}

    class R:
        status_code = 200
        def json(self):
            return {"id": "re_1"}

    async def fake(method, target, headers=None, **kw):
        seen.update(host=target.host, path=target.path, headers=headers, kw=kw)
        return R()
    monkeypatch.setattr(P, "safe_request", fake)
    monkeypatch.setenv("MARSHALL_X_STRIPE_API_KEY", "sk_test_dummy")
    r = run(P.StripeRefundAdapter().call({"charge_id": "ch_123", "amount": 250, "_idempotency_key": "IDEM"}))
    assert r["status"] == "ok" and r["provider_id"] == "re_1"
    assert seen["host"] == "api.stripe.com" and seen["path"] == "/v1/refunds"
    assert seen["headers"]["Idempotency-Key"] == "IDEM"
    assert seen["kw"]["data"] == {"charge": "ch_123", "amount": "250"}


def test_breaker_opens(monkeypatch):
    calls = {"n": 0}

    async def down(*a, **k):
        calls["n"] += 1
        raise OSError("down")
    monkeypatch.setattr(P, "safe_request", down)
    monkeypatch.setenv("MARSHALL_X_STRIPE_API_KEY", "sk_test_dummy")
    conn = P.StripeConnector()
    for _ in range(5):
        r = run(conn.send("/v1/refunds", headers={}))
    assert r["error"] == "circuit_open" and calls["n"] == 3
