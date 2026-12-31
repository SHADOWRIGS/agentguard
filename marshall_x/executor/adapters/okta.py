"""Okta connector — real IAM actions over Okta's management API.

This is the first real (non-mock) connector. It is used by the IAM adapters
when ``MARSHALL_X_OKTA_URL`` is configured; without it the adapters stay in mock
mode so pilots can run dry-run safely before touching a live directory.

Endpoints used (Okta Management API):
- revoke a user's sessions:  DELETE /api/v1/users/{userId}/sessions
- suspend (block) a user:    POST   /api/v1/users/{userId}/lifecycle/suspend
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from marshall_x import net_safety
from marshall_x.config import get_settings

# Okta's own tenant domains. A custom Okta domain (e.g. login.bank.eu) must be
# named explicitly in MARSHALL_X_OKTA_ALLOWED_HOSTS (comma-separated, exact).
OKTA_HOST_SUFFIXES = (".okta.com", ".oktapreview.com", ".okta-emea.com", ".okta-gov.com")


class OktaConfigError(ValueError):
    """The Okta base URL is not one we will send an SSWS token to."""


def _allowed_extra_hosts() -> set[str]:
    raw = os.environ.get("MARSHALL_X_OKTA_ALLOWED_HOSTS", "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _is_public_ip(ip: str) -> bool:
    return net_safety.is_public_ip(ip)


def _resolve(host: str) -> list[str]:
    """Addresses the host resolves to (patched in tests)."""
    return net_safety.resolve(host, 443)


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
            "MARSHALL_X_OKTA_ALLOWED_HOSTS"
        )
    if resolve:
        try:
            addrs = _resolve(host)
        except OSError as exc:
            raise OktaConfigError(f"Okta host {host!r} does not resolve") from exc
        if not addrs or not all(_is_public_ip(a) for a in addrs):
            raise OktaConfigError(f"Okta host {host!r} resolves to a non-public address")
    return f"https://{host}"


class _Breaker(net_safety.CircuitBreaker):
    """Okta's breaker: the shared :class:`net_safety.CircuitBreaker`."""

    def __init__(self, threshold: int = 5, cooldown: float = 60.0, clock=time.monotonic):
        super().__init__(threshold=threshold, cooldown=cooldown, clock=clock)


# One breaker per Okta tenant, shared by every client in the process.
_BREAKERS: dict[str, _Breaker] = {}


def _breaker_for(base_url: str) -> _Breaker:
    return _BREAKERS.setdefault(base_url, _Breaker())


# Okta user ids are 20-char ids ("00u1a2b3...") or a login (an email). Anything
# else (slashes, "..", "?", "#", spaces, control characters) is refused outright
# rather than escaped: a forged id should fail, not reach Okta in a new shape.
_USER_ID_RE = re.compile(r"^[A-Za-z0-9_.@+-]{1,128}$")


def _safe_user_segment(user_id: str) -> str:
    """Validate a user id for use as one URL path segment. An empty,
    non-string or out-of-alphabet id is rejected so a malformed/forged id
    cannot reshape the URL (path traversal, extra segments, query injection)."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id is required and must be a non-empty string")
    if not _USER_ID_RE.fullmatch(user_id) or user_id in (".", "..") or ".." in user_id:
        raise ValueError("user_id has characters outside the Okta id alphabet")
    return quote(user_id, safe="@+")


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

    async def _send(self, method: str, path: str) -> tuple[int | None, str]:
        """Send one request with every SEC-06 check. Returns (http_status, error).

        The URL is validated BEFORE the token is attached; the host is resolved
        once per request and the connection is pinned to that validated address,
        so DNS rebinding between the check and the connect cannot send the token
        to an internal host; redirects are never followed (a 3xx would carry the
        SSWS header to wherever it points); a tenant that keeps failing trips the
        breaker and further calls fail closed without leaving the process."""
        try:
            base = validate_okta_base_url(self.base_url, resolve=False)
        except OktaConfigError as exc:
            return None, f"okta_url_refused: {exc}"
        breaker = _breaker_for(base)
        if not breaker.allow():
            return None, "circuit_open"
        host = base.removeprefix("https://")
        target = net_safety.Target(host=host, port=443, path=path)
        try:
            addrs = _resolve(host)
        except OSError:
            return None, f"okta_url_refused: Okta host {host!r} does not resolve"
        if not addrs or not all(_is_public_ip(a) for a in addrs):
            return None, f"okta_url_refused: Okta host {host!r} resolves to a non-public address"
        ip = addrs[0]
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                r = await client.request(
                    method,
                    net_safety.pinned_url(target, ip),
                    headers={**self._headers(), "Host": host},
                    extensions={"sni_hostname": host},
                )
        except httpx.HTTPError as exc:
            breaker.record(False)
            return None, f"transport_error: {type(exc).__name__}"
        if 300 <= r.status_code < 400:
            breaker.record(False)
            return r.status_code, "redirect_refused"
        breaker.record(r.status_code < 500)
        return r.status_code, "" if r.status_code < 300 else "http_error"

    async def revoke_sessions(self, user_id: str) -> dict[str, Any]:
        try:
            path = f"/api/v1/users/{_safe_user_segment(user_id)}/sessions"
        except ValueError as exc:
            return {"status": "error", "http_status": None, "user_id": str(user_id)[:64],
                    "backend": "okta", "error": f"invalid_user_id: {exc}"}
        status, error = await self._send("DELETE", path)
        # Okta's session API is user-scoped: this ends ALL of the user's active
        # sessions, not one token. Say so plainly so the blast radius is honest.
        out = {"status": "revoked" if not error else "error",
               "http_status": status, "user_id": user_id, "backend": "okta",
               "scope": "all_user_sessions"}
        if error:
            out["error"] = error
        return out

    async def suspend_user(self, user_id: str) -> dict[str, Any]:
        try:
            path = f"/api/v1/users/{_safe_user_segment(user_id)}/lifecycle/suspend"
        except ValueError as exc:
            return {"status": "error", "http_status": None, "user_id": str(user_id)[:64],
                    "backend": "okta", "error": f"invalid_user_id: {exc}"}
        status, error = await self._send("POST", path)
        out = {"status": "blocked" if not error else "error",
               "http_status": status, "user_id": user_id, "backend": "okta"}
        if error:
            out["error"] = error
        return out
