"""Webhook alerts (Slack / Teams incoming webhooks or any JSON endpoint)."""

from __future__ import annotations

from typing import Any

import httpx


async def send_alert(webhook_url: str, title: str, details: dict[str, Any], timeout: float = 5.0) -> bool:
    payload = {"text": f"[Marshall X] {title}", "details": details}
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(webhook_url, json=payload)
    return resp.status_code < 300
