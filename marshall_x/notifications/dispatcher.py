"""Webhook alerts (Slack / Teams incoming webhooks or any JSON endpoint).

Outbound like every other connector (MARSHALL_X_RULES.md section 3, egress):
https only, no credentials in the URL, the host must resolve only to public
addresses (resolved once, connection pinned to that address), redirects are not
followed. MARSHALL_X_ALERT_HOSTS (comma-separated) narrows it to an allow-list;
unset, any public host is accepted, since the operator sets the URL.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from marshall_x import net_safety

logger = logging.getLogger(__name__)


def _target(webhook_url: str) -> net_safety.Target:
    hosts = tuple(h.strip() for h in os.environ.get("MARSHALL_X_ALERT_HOSTS", "").split(",") if h.strip())
    return net_safety.check_url(webhook_url, allowed_hosts=hosts, allow_any_public_host=not hosts)


async def send_alert(webhook_url: str, title: str, details: dict[str, Any], timeout: float = 5.0) -> bool:
    payload = {"text": f"[Marshall X] {title}", "details": details}
    try:
        target = _target(webhook_url)
        resp = await net_safety.safe_request("POST", target, json=payload, timeout=timeout)
    except net_safety.UnsafeTarget as exc:
        logger.warning("alert webhook refused: %s", exc)
        return False
    except httpx.HTTPError as exc:
        logger.warning("alert webhook failed: %s", type(exc).__name__)
        return False
    return resp.status_code < 300
