"""Outbound-call safety shared by every live connector (Okta, SIEM, payments, anchors).

A connector that carries a credential (an Okta SSWS token, a Splunk HEC token, a
Stripe key) must never be talked into sending it somewhere else. The checks:

* https only, no credentials / odd ports in the URL;
* the host must be on the connector's allow-list (exact host or suffix);
* every address the host resolves to must be globally routable — private,
  loopback, link-local, multicast, reserved, unspecified, CGNAT, IPv6
  unique-local / site-local and IPv4 addresses embedded in IPv6 are refused;
* **DNS rebinding**: the name is resolved ONCE per request, the address is
  validated, and the connection goes to that pinned address (TLS SNI and
  certificate check still use the host name). httpx never resolves the name a
  second time, so a resolver that answers "public" to the check and "10.0.0.5"
  to the connect cannot redirect the request;
* redirects are never followed (a 3xx would carry the credential onward).
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx


class UnsafeTarget(ValueError):
    """The URL or the address it resolves to is not one we will call."""


def _embedded_v4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]
    return None


def is_public_ip(ip: str) -> bool:
    """True only for a globally routable unicast address."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        inner = _embedded_v4(addr)
        if inner is not None and not is_public_ip(str(inner)):
            return False
        if addr.is_site_local:
            return False
    bad = (
        addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
        or addr.is_reserved or addr.is_unspecified or not addr.is_global
    )
    return not bad


def resolve(host: str, port: int = 443) -> list[str]:
    """Addresses ``host`` resolves to (patched in tests)."""
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    path: str  # path + "?query", always starting with "/"


def check_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] | set[str] = (),
    allowed_suffixes: tuple[str, ...] = (),
    allow_any_public_host: bool = False,
    allowed_ports: tuple[int, ...] = (443,),
) -> Target:
    """Validate the shape of ``url`` (no DNS). Raises :class:`UnsafeTarget`."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise UnsafeTarget("URL must use https://")
    if parts.username or parts.password:
        raise UnsafeTarget("URL must not carry credentials")
    if parts.fragment:
        raise UnsafeTarget("URL must not carry a fragment")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeTarget("URL has no host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UnsafeTarget("URL must name a host, not an IP address")
    port = parts.port or 443
    if port not in allowed_ports:
        raise UnsafeTarget(f"port {port} is not allowed")
    exact = {h.lower().rstrip(".") for h in allowed_hosts}
    if not allow_any_public_host and not (host in exact or host.endswith(tuple(allowed_suffixes))):
        raise UnsafeTarget(f"host {host!r} is not on this connector's allow-list")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(host=host, port=port, path=path)


def pin_address(target: Target) -> str:
    """Resolve once and return the address to connect to, or raise."""
    try:
        addrs = resolve(target.host, target.port)
    except OSError as exc:
        raise UnsafeTarget(f"host {target.host!r} does not resolve") from exc
    if not addrs:
        raise UnsafeTarget(f"host {target.host!r} does not resolve")
    bad = [a for a in addrs if not is_public_ip(a)]
    if bad:
        raise UnsafeTarget(f"host {target.host!r} resolves to a non-public address {bad[0]}")
    return addrs[0]


def pinned_url(target: Target, ip: str) -> str:
    literal = f"[{ip}]" if ":" in ip else ip
    port = "" if target.port == 443 else f":{target.port}"
    return f"https://{literal}{port}{target.path}"


async def safe_request(
    method: str,
    target: Target,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """Send one request to ``target`` over a pinned, validated address.

    The certificate is still checked against the host name (``sni_hostname``),
    the Host header carries the name, redirects are not followed."""
    ip = pin_address(target)
    hdrs = {**(headers or {}), "Host": target.host if target.port == 443 else f"{target.host}:{target.port}"}
    ext = {"sni_hostname": target.host}
    if client is not None:
        return await client.request(method, pinned_url(target, ip), headers=hdrs, extensions=ext, **kwargs)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as c:
        return await c.request(method, pinned_url(target, ip), headers=hdrs, extensions=ext, **kwargs)


class CircuitBreaker:
    """Opens after ``threshold`` consecutive failures; while open, calls fail
    closed without touching the network until ``cooldown`` seconds pass, then
    one call is let through (half-open) and one more failure re-opens it."""

    def __init__(self, threshold: int = 5, cooldown: float = 60.0, clock=None):
        import time

        self.threshold, self.cooldown = threshold, cooldown
        self._clock = clock or time.monotonic
        self.failures = 0
        self.opened_at: float | None = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if self._clock() - self.opened_at >= self.cooldown:
            self.opened_at = None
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
