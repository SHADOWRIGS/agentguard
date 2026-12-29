"""Push decision records to a SIEM HTTP collector (Splunk HEC, Sentinel, Elastic)."""

from __future__ import annotations

from typing import Any

import httpx


async def export_to_siem(
    endpoint_url: str,
    event: dict[str, Any],
    api_token: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(endpoint_url, json={"event": event}, headers=headers)
    return {"status_code": resp.status_code, "ok": resp.status_code < 300}
