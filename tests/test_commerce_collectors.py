"""Trusted read-only collectors: Stripe / Adyen / ERP webhooks yield facts only
with a valid signature; forged, stale or unsigned webhooks yield nothing."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from marshall_x.evidence.collector import bundle_is_trusted
from marshall_x.evidence.collectors.commerce_webhooks import (
    AdyenCollector,
    ERPCollector,
    StripeCollector,
    WebhookRejected,
    adyen_signature,
)
from marshall_x.models import EvidenceBundle

NOW = 1_800_000_000


def _stripe(body: bytes, secret="whsec_x", ts=NOW):
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def test_stripe_valid_refund_fact_is_trusted():
    body = json.dumps({"type": "charge.refunded", "livemode": False,
                       "data": {"object": {"id": "ch_1", "amount": 500, "currency": "eur",
                                           "refunded": True}}}).encode()
    facts = StripeCollector("whsec_x").collect(body, _stripe(body), now=NOW)
    assert facts[0].value["refunded"] is True and facts[0].provenance == "collector:stripe"
    assert bundle_is_trusted(EvidenceBundle(case_id="c", facts=facts))


@pytest.mark.parametrize("hdr", ["", "t=1800000000,v1=deadbeef", "v1=abc", "t=x,v1=y"])
def test_stripe_forged_signature_rejected(hdr):
    with pytest.raises(WebhookRejected):
        StripeCollector("whsec_x").collect(b"{}", hdr, now=NOW)


def test_stripe_replay_outside_tolerance_rejected():
    body = b"{}"
    with pytest.raises(WebhookRejected, match="tolerance"):
        StripeCollector("whsec_x").collect(body, _stripe(body, ts=NOW - 3600), now=NOW)


def test_stripe_tampered_body_rejected():
    body = b'{"type":"charge.refunded"}'
    hdr = _stripe(body)
    with pytest.raises(WebhookRejected):
        StripeCollector("whsec_x").collect(b'{"type":"charge.succeeded"}', hdr, now=NOW)


def test_adyen_valid_and_forged():
    key = "44782DEF547AAA06C910C43932B1EB0C71FC68D9D0C057550C48EC2ACF6BA056"
    item = {"pspReference": "PSP1", "merchantAccountCode": "Shop", "merchantReference": "R1",
            "amount": {"value": 1000, "currency": "EUR"}, "eventCode": "REFUND", "success": "true"}
    item["additionalData"] = {"hmacSignature": adyen_signature(item, key)}
    facts = AdyenCollector(key).collect({"notificationItems": [{"NotificationRequestItem": item}]})
    assert facts[0].value["status"] == "success" and facts[0].provenance == "collector:adyen"
    item["amount"]["value"] = 999999  # tamper after signing
    with pytest.raises(WebhookRejected):
        AdyenCollector(key).collect({"notificationItems": [{"NotificationRequestItem": item}]})


def test_adyen_no_key_rejected():
    with pytest.raises(WebhookRejected):
        AdyenCollector("").collect({"notificationItems": [{"NotificationRequestItem": {}}]})


def _erp(body: bytes, secret="erp-secret", ts=NOW):
    return str(ts), hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()


def test_erp_supplier_bank_change_detected():
    body = json.dumps({"type": "supplier.updated", "supplier_id": "S9",
                       "changed_fields": ["iban", "phone"]}).encode()
    ts, sig = _erp(body)
    f = ERPCollector("erp-secret").collect(body, ts, sig, now=NOW)[0]
    assert f.value["vendor_bank_changed"] is True and f.provenance == "collector:erp"


def test_erp_forged_rejected():
    body = b'{"type":"supplier.updated","changed_fields":[]}'
    with pytest.raises(WebhookRejected):
        ERPCollector("erp-secret").collect(body, str(NOW), "00" * 32, now=NOW)
    with pytest.raises(WebhookRejected):
        ERPCollector("").collect(body, *_erp(body), now=NOW)
