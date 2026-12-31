"""Python SDK: put any agent function behind the Marshall X runtime gateway.

    mx = MarshallXClient("http://gateway:8000", api_key=os.environ["MARSHALL_X_API_KEY"])

    @mx.protect(agent_id="payments-bot", intent="payment.transfer")
    def transfer(payment_ctx: dict) -> str: ...

The decorated call goes to ``/v1/evaluate`` first; anything but ALLOW raises
``MarshallXBlocked`` and the function never runs. On ALLOW the one-shot token is
consumed at ``/v1/execute`` before the function runs, so a decision is used once.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

import httpx


class MarshallXBlocked(PermissionError):
    def __init__(self, intent: str, decision: dict[str, Any]) -> None:
        self.decision = decision
        super().__init__(f"Marshall X {decision.get('verdict')} {intent}: {decision.get('matched_rule')}")


class MarshallXClient:
    def __init__(self, base_url: str = "http://localhost:8000", api_key: str = "",
                 tenant_id: str = "default", timeout: float = 5.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id
        # The gateway reads the key from X-API-Key (see marshall_x.gateway.auth).
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self._client = httpx.Client(timeout=timeout, transport=transport)

    def evaluate(self, agent_id: str, intent: str, args: dict[str, Any], **extra: Any) -> dict[str, Any]:
        r = self._client.post(
            f"{self.base_url}/v1/evaluate",
            json={"tenant_id": self.tenant_id, "agent_id": agent_id, "intent": intent, "args": args, **extra},
            headers=self.headers,
        )
        r.raise_for_status()
        return r.json()

    def execute(self, decision: dict[str, Any], agent_id: str, intent: str, args: dict[str, Any]) -> dict[str, Any]:
        r = self._client.post(
            f"{self.base_url}/v1/execute",
            json={"case_id": decision["case_id"], "agent_id": agent_id, "tenant_id": self.tenant_id,
                  "action": intent, "args": args,
                  **decision["capability_token"]},
            headers=self.headers,
        )
        r.raise_for_status()
        return r.json()

    def protect(self, agent_id: str, intent: str) -> Callable:
        def decorator(fn: Callable) -> Callable:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if args:
                    raise TypeError("protected functions take keyword arguments only, so the gateway sees them all")
                decision = self.evaluate(agent_id, intent, kwargs)
                if decision.get("verdict") != "ALLOW" or not decision.get("capability_token"):
                    raise MarshallXBlocked(intent, decision)
                self.execute(decision, agent_id, intent, kwargs)
                return fn(**kwargs)
            return wrapper
        return decorator
