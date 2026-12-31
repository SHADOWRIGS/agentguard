"""Push decision records to a SIEM: Splunk HEC, Microsoft Sentinel, Elastic.

Every send goes through the same checks as the Okta connector
(:mod:`marshall_x.net_safety`): https only, the host must be a known SIEM
endpoint or listed in ``MARSHALL_X_SIEM_ALLOWED_HOSTS``, every resolved address
must be public and the connection is pinned to it (no DNS rebinding), and
redirects are never followed. PII is stripped from the event before it leaves
(:func:`marshall_x.vault.pii.redact_pii`). Transient failures (transport errors,
429, 5xx) are retried with exponential backoff; a 4xx is not retried.

Formats:

* ``splunk``   — HEC ``/services/collector/event``, ``Authorization: Splunk <token>``,
  body ``{"time", "sourcetype", "source", "event"}``.
* ``sentinel`` — Azure Monitor Logs Ingestion API (the DCR endpoint behind
  Sentinel), ``Authorization: Bearer <Entra token>``, body is a JSON array.
* ``elastic``  — ``POST /<index>/_doc``, ``Authorization: ApiKey <key>``,
  body is the event with ``@timestamp``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from marshall_x import net_safety
from marshall_x.vault.pii import redact_pii

logger = logging.getLogger(__name__)

FORMATS = ("splunk", "sentinel", "elastic")

# Managed SIEM endpoints we accept without extra configuration.
SIEM_HOST_SUFFIXES = (
    ".splunkcloud.com",
    ".ingest.monitor.azure.com",     # Logs Ingestion API (DCR / DCE)
    ".ods.opinsights.azure.com",     # legacy Data Collector API
    ".elastic-cloud.com", ".es.io", ".found.io",
)
SIEM_PORTS = (443, 8088, 9243)  # HEC on 8088 and Elastic Cloud on 9243 are common


def _extra_hosts() -> set[str]:
    raw = os.environ.get("MARSHALL_X_SIEM_ALLOWED_HOSTS", "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def detect_format(endpoint_url: str) -> str:
    u = endpoint_url.lower()
    if "/services/collector" in u or "splunk" in u:
        return "splunk"
    if "ingest.monitor.azure.com" in u or "opinsights.azure.com" in u or "/datacollectionrules/" in u:
        return "sentinel"
    return "elastic" if "/_doc" in u or "elastic" in u or "/_bulk" in u else "splunk"


def build_request(fmt: str, event: dict[str, Any], api_token: str | None,
                  *, sourcetype: str = "marshall_x:decision") -> tuple[dict[str, str], Any]:
    """Headers and JSON body for one event in the given SIEM format."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown SIEM format {fmt!r}")
    headers = {"Content-Type": "application/json"}
    now = datetime.now(UTC)
    if fmt == "splunk":
        if api_token:
            headers["Authorization"] = f"Splunk {api_token}"
        body: Any = {"time": round(now.timestamp(), 3), "sourcetype": sourcetype,
                     "source": "marshall_x", "event": event}
    elif fmt == "sentinel":
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        body = [{"TimeGenerated": now.isoformat(), **event}]
    else:
        if api_token:
            headers["Authorization"] = f"ApiKey {api_token}"
        body = {"@timestamp": now.isoformat(), **event}
    return headers, body


async def send_siem_event(
    endpoint_url: str,
    event: dict[str, Any],
    api_token: str | None = None,
    *,
    fmt: str | None = None,
    timeout: float = 5.0,
    retries: int = 3,
    backoff: float = 0.5,
    sleep=asyncio.sleep,
) -> dict[str, Any]:
    """Send one event. Never raises for a SIEM-side problem: the result says
    what happened (``ok``, ``http_status``, ``attempts``, ``error``)."""
    fmt = fmt or detect_format(endpoint_url)
    try:
        target = net_safety.check_url(
            endpoint_url, allowed_hosts=_extra_hosts(), allowed_suffixes=SIEM_HOST_SUFFIXES,
            allowed_ports=SIEM_PORTS,
        )
    except net_safety.UnsafeTarget as exc:
        return {"ok": False, "http_status": None, "attempts": 0, "error": f"siem_url_refused: {exc}"}
    clean, redactions = redact_pii(event)
    headers, body = build_request(fmt, clean, api_token)
    attempts, status, error = 0, None, ""
    for attempt in range(retries + 1):
        attempts = attempt + 1
        try:
            resp = await net_safety.safe_request("POST", target, headers=headers, json=body, timeout=timeout)
        except net_safety.UnsafeTarget as exc:
            return {"ok": False, "http_status": None, "attempts": attempts, "error": f"siem_url_refused: {exc}"}
        except httpx.HTTPError as exc:
            status, error = None, f"transport_error: {type(exc).__name__}"
        else:
            status = resp.status_code
            if 300 <= status < 400:
                return {"ok": False, "http_status": status, "attempts": attempts, "error": "redirect_refused"}
            if status < 300:
                return {"ok": True, "http_status": status, "attempts": attempts, "format": fmt,
                        "redactions": len(redactions)}
            error = "http_error"
            if status != 429 and status < 500:
                break  # a 4xx will not get better on retry
        if attempt < retries:
            await sleep(backoff * (2 ** attempt))
    return {"ok": False, "http_status": status, "attempts": attempts, "error": error, "format": fmt}


async def export_to_siem(
    endpoint_url: str,
    event: dict[str, Any],
    api_token: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Backwards-compatible entry point used by the gateways."""
    started = time.monotonic()
    out = await send_siem_event(endpoint_url, event, api_token, timeout=timeout)
    out.setdefault("status_code", out.get("http_status"))
    out["elapsed_ms"] = round((time.monotonic() - started) * 1000, 1)
    if not out["ok"]:
        logger.warning("SIEM export failed: %s", out.get("error"))
    return out
