from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

import httpx


class MarshallXClient:
    """Thin client + @protect decorator for LangChain/CrewAI/custom agents."""

    def __init__(self, base_url: str = "http://localhost:8000", api_key: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

    def evaluate(self, agent_id: str, action: str, args: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=5.0) as client:
            r = client.post(
                f"{self.base_url}/v1/evaluate",
                json={"agent_id": agent_id, "action": action, "args": args},
                headers=self.headers,
            )
            r.raise_for_status()
            return r.json()

    def protect(self, agent_id: str, action_name: str) -> Callable:
        def decorator(fn: Callable) -> Callable:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                verdict = self.evaluate(agent_id, action_name, {"kwargs": kwargs})
                if verdict.get("verdict") != "ALLOW":
                    raise PermissionError(f"Marshall X blocked {action_name}: {verdict}")
                return fn(*args, **kwargs)
            return wrapper
        return decorator
