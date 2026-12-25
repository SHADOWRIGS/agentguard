"""Client for the Governor service — all an agent-side process ever gets.

It can ask for an action and read back the verdict. It holds no policy, no
signing key and no tool credentials, so there is nothing here to call a tool
with. Every failure raises; no error is ever turned into permission.
"""

from __future__ import annotations

from typing import Any

import httpx

from agentguard.models import DebateOutput


class GovernorUnavailable(RuntimeError):
    """The Governor could not be reached. Nothing was authorised."""


class GovernorRefused(RuntimeError):
    """The Governor rejected the request itself (auth, unknown case, bad args)."""

    def __init__(self, status_code: int, detail: Any) -> None:
        super().__init__(f"governor returned {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


class GovernorClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url
        self._headers = {"X-API-Key": api_key}
        self._timeout = timeout
        self._transport = transport

    async def _call(self, method: str, path: str, body: dict | None = None) -> Any:
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                headers=self._headers,
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                resp = await client.request(method, path, json=body)
        except httpx.HTTPError as exc:
            raise GovernorUnavailable(f"{type(exc).__name__}: {exc}") from exc
        try:
            data = resp.json()
        except ValueError as exc:
            raise GovernorUnavailable(f"non-JSON reply, status {resp.status_code}") from exc
        if resp.status_code >= 500:
            raise GovernorUnavailable(f"status {resp.status_code}")
        if resp.status_code >= 400:
            raise GovernorRefused(resp.status_code, data.get("detail", data))
        return data

    async def open_case(
        self,
        intent: str,
        args: dict[str, Any],
        claims: dict[str, Any] | None = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Register a request; returns ``case_id`` and the evidence bundle."""
        return await self._call("POST", "/v1/cases", {
            "intent": intent, "args": args, "claims": claims or {}, "tenant_id": tenant_id,
        })

    async def decide(
        self, case_id: str, debate_outputs: list[DebateOutput] | None = None
    ) -> dict[str, Any]:
        """Ask for the verdict; an ALLOW is executed inside the service."""
        return await self._call("POST", f"/v1/cases/{case_id}/decide", {
            "debate_outputs": [o.model_dump(mode="json") for o in debate_outputs or []],
        })

    async def request_action(
        self, intent: str, args: dict[str, Any], claims: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        opened = await self.open_case(intent, args, claims)
        return await self.decide(opened["case_id"])

    async def list_cases(self) -> list[dict[str, Any]]:
        return await self._call("GET", "/v1/cases")

    async def timeline(self, case_id: str) -> list[dict[str, Any]]:
        return (await self._call("GET", f"/v1/cases/{case_id}"))["timeline"]

    async def replay(self, case_id: str) -> dict[str, Any]:
        return await self._call("POST", f"/v1/cases/{case_id}/replay")

    async def export(self, case_id: str) -> dict[str, Any]:
        return await self._call("GET", f"/v1/cases/{case_id}/export")
