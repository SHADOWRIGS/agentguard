"""Okta connector — real IAM actions over Okta's management API.

This is the first real (non-mock) connector. It is used by the IAM adapters
when ``MARSHALIX_OKTA_URL`` is configured; without it the adapters stay in mock
mode so pilots can run dry-run safely before touching a live directory.

Endpoints used (Okta Management API):
- revoke a user's sessions:  DELETE /api/v1/users/{userId}/sessions
- suspend (block) a user:    POST   /api/v1/users/{userId}/lifecycle/suspend
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from marshalix.config import get_settings

# Okta's own tenant domains. A custom Okta domain (e.g. login.bank.eu) must be
# named explicitly in MARSHALIX_OKTA_ALLOWED_HOSTS (comma-separated, exact).
OKTA_HOST_SUFFIXES = (".okta.com", ".oktapreview.com", ".okta-emea.com", ".okta-gov.com")


class OktaConfigError(ValueError):
    """The Okta base URL is not one we will send an SSWS token to."""


def _allowed_extra_hosts() -> set[str]:
    raw = os.environ.get("MARSHALIX_OKTA_ALLOWED_HOSTS", "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def _resolve(host: str) -> list[str]:
    """Addresses the host resolves to (patched in tests)."""
    return sorted({info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})


def validate_okta_base_url(base_url: str, *, resolve: bool = True) -> str:
    """Return the normalised base URL, or raise OktaConfigError (audit SEC-06).

    The SSWS token is an admin credential: it may only go over https, to an Okta
    tenant host (or a custom domain the operator listed), never to an IP
    literal, a private / loopback address, or a URL with credentials, a port,
    a path, a query or a fragment that could reshape where it lands."""
    parts = urlsplit(base_url)
    if parts.scheme != "https":
        raise OktaConfigError("Okta URL must use https://")
    if parts.username or parts.password:
        raise OktaConfigError("Okta URL must not carry credentials")
    if parts.port not in (None, 443):
        raise OktaConfigError("Okta URL must not set a port")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise OktaConfigError("Okta URL must be the bare tenant origin")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise OktaConfigError("Okta URL has no host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise OktaConfigError("Okta URL must be a host name, not an IP address")
    if not (host.endswith(OKTA_HOST_SUFFIXES) or host in _allowed_extra_hosts()):
        raise OktaConfigError(
            f"Okta host {host!r} is not an Okta domain; list a custom domain in "
            "MARSHALIX_OKTA_ALLOWED_HOSTS"
        )
    if resolve:
        try:
            addrs = _resolve(host)
        except OSError as exc:
            raise OktaConfigError(f"Okta host {host!r} does not resolve") from exc
        if not addrs or not all(_is_public_ip(a) for a in addrs):
            raise OktaConfigError(f"Okta host {host!r} resolves to a non-public address")
    return f"https://{host}"


class _Breaker:
    """Opens after ``threshold`` consecutive failures; while open, calls fail
    closed without touching the network, until ``cooldown`` seconds pass."""

    def __init__(self, threshold: int = 5, cooldown: float = 60.0, clock=time.monotonic):
        self.threshold, self.cooldown, self._clock = threshold, cooldown, clock
        self.failures = 0
        self.opened_at: float | None = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if self._clock() - self.opened_at >= self.cooldown:
            self.opened_at = None  # half-open: let one call try
            self.failures = self.threshold - 1
            return True
        return False

    def record(self, ok: bool) -> None:
        if ok:
            self.failures, self.opened_at = 0, None
            return
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = self._clock()


# One breaker per Okta tenant, shared by every client in the process.
_BREAKERS: dict[str, _Breaker] = {}


def _breaker_for(base_url: str) -> _Breaker:
    return _BREAKERS.setdefault(base_url, _Breaker())


def _safe_user_segment(user_id: str) -> str:
    """URL-encode a user id for safe use as a single path segment. An empty or
    non-string id is rejected so a malformed/forged id cannot reshape the URL
    (path traversal, extra path segments, query injection)."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id is required and must be a non-empty string")
    return quote(user_id, safe="")


def okta_sessions_url(base_url: str, user_id: str) -> str:
    return f"{base_url}/api/v1/users/{_safe_user_segment(user_id)}/sessions"


def okta_suspend_url(base_url: str, user_id: str) -> str:
    return f"{base_url}/api/v1/users/{_safe_user_segment(user_id)}/lifecycle/suspend"


class OktaClient:
    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: float = 15.0):
        s = get_settings()
        self.base_url = (base_url if base_url is not None else s.okta_url).rstrip("/")
        self.token = token if token is not None else s.okta_token
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.token)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"SSWS {self.token}", "Accept": "application/json"}

    async def _send(self, method: str, path_url: str) -> tuple[int | None, str]:
        """Send one request with every SEC-06 check. Returns (http_status, error).

        The URL is validated BEFORE the token is attached; redirects are never
        followed (a 3xx would carry the SSWS header to wherever it points); a
        tenant that keeps failing trips the breaker and further calls fail
        closed without leaving the process."""
        try:
            base = validate_okta_base_url(self.base_url)
        except OktaConfigError as exc:
            return None, f"okta_url_refused: {exc}"
        breaker = _breaker_for(base)
        if not breaker.allow():
            return None, "circuit_open"
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                r = await client.request(method, path_url, headers=self._headers())
        except httpx.HTTPError as exc:
            breaker.record(False)
            return None, f"transport_error: {type(exc).__name__}"
        if 300 <= r.status_code < 400:
            breaker.record(False)
            return r.status_code, "redirect_refused"
        breaker.record(r.status_code < 500)
        return r.status_code, "" if r.status_code < 300 else "http_error"

    async def revoke_sessions(self, user_id: str) -> dict[str, Any]:
        url = okta_sessions_url(self.base_url, user_id)
        status, error = await self._send("DELETE", url)
        # Okta's session API is user-scoped: this ends ALL of the user's active
        # sessions, not one token. Say so plainly so the blast radius is honest.
        out = {"status": "revoked" if not error else "error",
               "http_status": status, "user_id": user_id, "backend": "okta",
               "scope": "all_user_sessions"}
        if error:
            out["error"] = error
        return out

    async def suspend_user(self, user_id: str) -> dict[str, Any]:
        url = okta_suspend_url(self.base_url, user_id)
        status, error = await self._send("POST", url)
        out = {"status": "blocked" if not error else "error",
               "http_status": status, "user_id": user_id, "backend": "okta"}
        if error:
            out["error"] = error
        return out
