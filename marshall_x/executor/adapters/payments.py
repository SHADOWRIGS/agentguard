"""Payment and ERP execution adapters: Stripe refund, Adyen refund, ERP purchase order.

Each adapter runs as a mock unless its connector is configured through the
environment. No key ships with the code, and nothing here calls out unless the
operator sets the key *and* the base URL passes :mod:`marshall_x.net_safety`
(https only, host on the connector's allow-list, every resolved address public,
connection pinned to the checked address, no redirects).

Arguments are validated before anything else, mock or live:

* ``amount`` is an integer in minor units (cents), ``> 0`` and at most the
  per-call cap ``MARSHALL_X_PAYMENTS_MAX_MINOR`` (default 100 000 = 1 000.00).
  A float, a string, a bool, zero or a negative number is refused, so an agent
  cannot smuggle ``"-500"`` or ``1e9`` past the Governor's numeric rules.
* ``currency`` is a three-letter ISO code from a fixed list.
* ids match a strict pattern, so they cannot carry a path or a query.

The execution engine's idempotency key is passed to the provider's own
idempotency header, so a retried step can never refund twice on the provider
side either.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from typing import Any

from marshall_x.executor.adapters.base import BaseAdapter
from marshall_x.net_safety import CircuitBreaker, UnsafeTarget, check_url, safe_request

CURRENCIES = {"EUR", "USD", "GBP", "CHF", "ILS", "SEK", "NOK", "DKK", "PLN", "CZK", "JPY", "CAD", "AUD"}
_ID = re.compile(r"^[A-Za-z0-9_-]{3,64}$")


class PaymentArgError(ValueError):
    pass


def _cap() -> int:
    try:
        return max(1, int(os.environ.get("MARSHALL_X_PAYMENTS_MAX_MINOR", "100000")))
    except ValueError:
        return 100000


def validate_amount(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise PaymentArgError("amount must be an integer in minor units")
    if v <= 0:
        raise PaymentArgError("amount must be positive")
    if v > _cap():
        raise PaymentArgError("amount is above the per-call cap")
    return v


def validate_currency(v: Any) -> str:
    if not isinstance(v, str) or v.upper() not in CURRENCIES:
        raise PaymentArgError("currency must be a supported ISO 4217 code")
    return v.upper()


def validate_id(name: str, v: Any) -> str:
    if not isinstance(v, str) or not _ID.match(v):
        raise PaymentArgError(f"{name} is malformed")
    return v


class _Connector:
    """Shared plumbing: config, allow-listed base URL, breaker, pinned send."""

    env_key = ""
    env_url = ""
    default_url = ""
    allowed_suffixes: tuple[str, ...] = ()

    def __init__(self) -> None:
        self.key = os.environ.get(self.env_key, "")
        self.base = os.environ.get(self.env_url, self.default_url).rstrip("/")
        self.breaker = CircuitBreaker(threshold=3, cooldown=60.0)

    @property
    def configured(self) -> bool:
        return bool(self.key and self.base)

    async def send(self, path: str, *, headers: dict[str, str], **kw: Any) -> dict[str, Any]:
        if not self.breaker.allow():
            return {"status": "failed", "error": "circuit_open"}
        try:
            target = check_url(self.base + path, allowed_suffixes=self.allowed_suffixes)
            resp = await safe_request("POST", target, headers=headers, timeout=10.0, **kw)
        except UnsafeTarget as exc:
            self.breaker.record(False)
            return {"status": "failed", "error": f"unsafe_target: {exc}"}
        except Exception as exc:  # noqa: BLE001 — network errors fail closed
            self.breaker.record(False)
            return {"status": "failed", "error": f"network: {type(exc).__name__}"}
        ok = 200 <= resp.status_code < 300
        self.breaker.record(ok)
        if not ok:
            return {"status": "failed", "error": f"http_{resp.status_code}"}
        try:
            body = resp.json()
        except ValueError:
            body = {}
        return {"status": "ok", "provider_id": str(body.get("id") or body.get("pspReference") or "")}


class StripeConnector(_Connector):
    env_key, env_url = "MARSHALL_X_STRIPE_API_KEY", "MARSHALL_X_STRIPE_API_BASE"
    default_url = "https://api.stripe.com"
    allowed_suffixes = (".stripe.com",)


class AdyenConnector(_Connector):
    env_key, env_url = "MARSHALL_X_ADYEN_API_KEY", "MARSHALL_X_ADYEN_API_BASE"
    default_url = ""  # account-specific live prefix; must be set explicitly
    allowed_suffixes = (".adyen.com", ".adyenpayments.com")


class ErpConnector(_Connector):
    env_key, env_url = "MARSHALL_X_ERP_API_KEY", "MARSHALL_X_ERP_API_BASE"
    default_url = ""

    def __init__(self) -> None:
        super().__init__()
        hosts = os.environ.get("MARSHALL_X_ERP_ALLOWED_HOSTS", "")
        self.allowed_suffixes = tuple("." + h.strip().lstrip(".") for h in hosts.split(",") if h.strip())

    @property
    def configured(self) -> bool:
        return super().configured and bool(self.allowed_suffixes)


def _now() -> str:
    return datetime.now(UTC).isoformat()


class StripeRefundAdapter(BaseAdapter):
    tool_name = "stripe_refund"
    scope = "single_charge"
    max_blast_radius = "one refund on one charge, capped per call"

    def _args(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "charge_id": validate_id("charge_id", args.get("charge_id")),
            "amount": validate_amount(args.get("amount")),
            "currency": validate_currency(args.get("currency", "EUR")),
        }

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        a = self._args(args)
        conn = StripeConnector()
        if not conn.configured:
            return {"status": "refunded", "backend": "mock", **a, "at": _now()}
        res = await conn.send(
            "/v1/refunds",
            headers={"Authorization": f"Bearer {conn.key}",
                     "Idempotency-Key": str(args.get("_idempotency_key", a["charge_id"]))},
            data={"charge": a["charge_id"], "amount": str(a["amount"])},
        )
        return {**res, "backend": "stripe", **a, "at": _now()}

    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"status": "would_refund", "dry_run": True, **self._args(args), "at": _now()}


class AdyenRefundAdapter(BaseAdapter):
    tool_name = "adyen_refund"
    scope = "single_payment"
    max_blast_radius = "one refund on one payment, capped per call"

    def _args(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "psp_reference": validate_id("psp_reference", args.get("psp_reference")),
            "merchant_account": validate_id("merchant_account", args.get("merchant_account")),
            "amount": validate_amount(args.get("amount")),
            "currency": validate_currency(args.get("currency", "EUR")),
        }

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        a = self._args(args)
        conn = AdyenConnector()
        if not conn.configured:
            return {"status": "refund_received", "backend": "mock", **a, "at": _now()}
        res = await conn.send(
            f"/checkout/v71/payments/{a['psp_reference']}/refunds",
            headers={"X-API-Key": conn.key,
                     "Idempotency-Key": str(args.get("_idempotency_key", a["psp_reference"]))},
            json={"merchantAccount": a["merchant_account"],
                  "amount": {"value": a["amount"], "currency": a["currency"]}},
        )
        return {**res, "backend": "adyen", **a, "at": _now()}

    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"status": "would_refund", "dry_run": True, **self._args(args), "at": _now()}


class ErpPurchaseOrderAdapter(BaseAdapter):
    tool_name = "erp_create_po"
    scope = "single_purchase_order"
    max_blast_radius = "one purchase order to one known supplier, capped per call"

    def _args(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "supplier_id": validate_id("supplier_id", args.get("supplier_id")),
            "sku": validate_id("sku", args.get("sku")),
            "quantity": validate_amount(args.get("quantity")),
            "amount": validate_amount(args.get("amount")),
            "currency": validate_currency(args.get("currency", "EUR")),
        }

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        a = self._args(args)
        conn = ErpConnector()
        if not conn.configured:
            return {"status": "po_created", "backend": "mock", **a, "at": _now()}
        res = await conn.send(
            "/purchase-orders",
            headers={"Authorization": f"Bearer {conn.key}",
                     "Idempotency-Key": str(args.get("_idempotency_key", a["supplier_id"]))},
            json=a,
        )
        return {**res, "backend": "erp", **a, "at": _now()}

    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"status": "would_create_po", "dry_run": True, **self._args(args), "at": _now()}
