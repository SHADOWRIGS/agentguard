"""Read-only commerce collectors: Stripe, Adyen and ERP/OMS webhooks → Facts.

These are *trusted* server-side collectors: a fact is produced only after the
sender's webhook signature checks out against a secret the operator configured,
so an agent cannot forge "the refund was already issued" or "the supplier's
bank account did not change". A webhook that fails verification raises
:class:`WebhookRejected` and yields no facts.

* Stripe  — ``Stripe-Signature: t=<ts>,v1=<hmac>``; HMAC-SHA256 of ``"<ts>.<body>"``
  with the endpoint secret, timestamp within ``tolerance`` seconds (replay).
* Adyen   — standard notification HMAC: base64 HMAC-SHA256 (hex key) over
  ``pspReference:originalReference:merchantAccountCode:merchantReference:value:currency:eventCode:success``.
* ERP/OMS — generic ``X-Marshall X-Timestamp`` + ``X-Marshall X-Signature``
  (hex HMAC-SHA256 of ``"<ts>.<body>"``), for SAP/Oracle/Odoo middleware.

Read-only: nothing here calls the PSP or the ERP back.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from marshall_x.models import Fact


class WebhookRejected(ValueError):
    """Signature missing, wrong, stale or the body is malformed."""


def _hmac_hex(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_stripe(body: bytes, sig_header: str, secret: str, *, tolerance: int = 300,
                  now: float | None = None) -> dict[str, Any]:
    if not secret:
        raise WebhookRejected("no Stripe webhook secret configured")
    parts: dict[str, list[str]] = {}
    for item in (sig_header or "").split(","):
        k, _, v = item.strip().partition("=")
        parts.setdefault(k, []).append(v)
    try:
        ts = int(parts.get("t", [""])[0])
    except ValueError as exc:
        raise WebhookRejected("Stripe-Signature has no timestamp") from exc
    if abs((now if now is not None else time.time()) - ts) > tolerance:
        raise WebhookRejected("Stripe webhook timestamp outside tolerance (replay?)")
    expected = _hmac_hex(secret.encode(), f"{ts}.".encode() + body)
    if not any(hmac.compare_digest(expected, v) for v in parts.get("v1", [])):
        raise WebhookRejected("Stripe signature mismatch")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise WebhookRejected("Stripe body is not JSON") from exc


_ADYEN_FIELDS = ("pspReference", "originalReference", "merchantAccountCode",
                 "merchantReference", "value", "currency", "eventCode", "success")


def adyen_signing_string(item: dict[str, Any]) -> str:
    amount = item.get("amount") or {}
    vals = {
        "pspReference": item.get("pspReference", ""),
        "originalReference": item.get("originalReference", ""),
        "merchantAccountCode": item.get("merchantAccountCode", ""),
        "merchantReference": item.get("merchantReference", ""),
        "value": str(amount.get("value", "")),
        "currency": amount.get("currency", ""),
        "eventCode": item.get("eventCode", ""),
        "success": str(item.get("success", "")),
    }
    return ":".join(str(vals[f]) for f in _ADYEN_FIELDS)


def adyen_signature(item: dict[str, Any], hmac_key_hex: str) -> str:
    key = bytes.fromhex(hmac_key_hex)
    return base64.b64encode(hmac.new(key, adyen_signing_string(item).encode(), hashlib.sha256).digest()).decode()


def verify_adyen_item(item: dict[str, Any], hmac_key_hex: str) -> None:
    if not hmac_key_hex:
        raise WebhookRejected("no Adyen HMAC key configured")
    got = ((item.get("additionalData") or {}).get("hmacSignature")) or ""
    try:
        expected = adyen_signature(item, hmac_key_hex)
    except ValueError as exc:
        raise WebhookRejected("Adyen HMAC key is not hex") from exc
    if not got or not hmac.compare_digest(expected, got):
        raise WebhookRejected("Adyen signature mismatch")


def verify_erp(body: bytes, ts_header: str, sig_header: str, secret: str, *, tolerance: int = 300,
               now: float | None = None) -> dict[str, Any]:
    if not secret:
        raise WebhookRejected("no ERP webhook secret configured")
    try:
        ts = int(ts_header)
    except (TypeError, ValueError) as exc:
        raise WebhookRejected("ERP webhook has no timestamp") from exc
    if abs((now if now is not None else time.time()) - ts) > tolerance:
        raise WebhookRejected("ERP webhook timestamp outside tolerance (replay?)")
    if not hmac.compare_digest(_hmac_hex(secret.encode(), f"{ts}.".encode() + body), sig_header or ""):
        raise WebhookRejected("ERP signature mismatch")
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise WebhookRejected("ERP body is not JSON") from exc
    if not isinstance(data, dict):
        raise WebhookRejected("ERP body must be an object")
    return data


class StripeCollector:
    def __init__(self, webhook_secret: str) -> None:
        self.secret = webhook_secret

    def collect(self, body: bytes, sig_header: str, *, now: float | None = None) -> list[Fact]:
        ev = verify_stripe(body, sig_header, self.secret, now=now)
        obj = (ev.get("data") or {}).get("object") or {}
        kind = ev.get("type", "")
        value = {
            "event_type": kind,
            "object_id": obj.get("id", ""),
            "amount_minor": obj.get("amount"),
            "currency": obj.get("currency", ""),
            "status": obj.get("status", ""),
            "customer": obj.get("customer", ""),
            "refunded": bool(obj.get("refunded", kind.startswith("charge.refund"))),
            "livemode": bool(ev.get("livemode", False)),
        }
        return [Fact(type="psp_event", value=value, provenance="collector:stripe")]


class AdyenCollector:
    def __init__(self, hmac_key_hex: str) -> None:
        self.key = hmac_key_hex

    def collect(self, notification: dict[str, Any]) -> list[Fact]:
        items = notification.get("notificationItems") or []
        if not isinstance(items, list) or not items:
            raise WebhookRejected("Adyen notification has no items")
        facts = []
        for wrapper in items:
            item = (wrapper or {}).get("NotificationRequestItem") or {}
            verify_adyen_item(item, self.key)
            amount = item.get("amount") or {}
            facts.append(Fact(type="psp_event", value={
                "event_type": item.get("eventCode", ""),
                "object_id": item.get("pspReference", ""),
                "amount_minor": amount.get("value"),
                "currency": amount.get("currency", ""),
                "status": "success" if str(item.get("success")) == "true" else "failed",
                "merchant_reference": item.get("merchantReference", ""),
            }, provenance="collector:adyen"))
        return facts


class ERPCollector:
    """Purchase orders, supplier master-data changes, returns from an ERP/OMS."""

    def __init__(self, webhook_secret: str) -> None:
        self.secret = webhook_secret

    def collect(self, body: bytes, ts_header: str, sig_header: str, *, now: float | None = None) -> list[Fact]:
        ev = verify_erp(body, ts_header, sig_header, self.secret, now=now)
        kind = str(ev.get("type", ""))
        if kind == "supplier.updated":
            changed = set(ev.get("changed_fields") or [])
            return [Fact(type="erp_ctx", value={
                "supplier_id": ev.get("supplier_id", ""),
                "vendor_bank_changed": bool(changed & {"iban", "bank_account", "bic", "bank_name"}),
                "changed_fields": sorted(changed),
            }, provenance="collector:erp")]
        if kind in ("po.created", "po.updated"):
            return [Fact(type="erp_ctx", value={
                "po_id": ev.get("po_id", ""), "supplier_id": ev.get("supplier_id", ""),
                "amount": ev.get("amount"), "currency": ev.get("currency", ""),
                "vendor_bank_changed": bool(ev.get("vendor_bank_changed_30d", False)),
            }, provenance="collector:erp")]
        return [Fact(type="erp_event", value={"type": kind}, provenance="collector:erp")]
