"""Target guard for the Ollama red-team layer.

This layer drives *attacking* agents, so the one rule that matters is where
their traffic is allowed to go: only our own synthetic Marshall X stand. The
guard here is the enforcement point, not a comment in a README — there is no
code path that fires at a public host.

- Loopback (``localhost`` / ``127.0.0.1`` / ``::1``) is always allowed.
- A private-LAN address (e.g. a second machine running the stand, as the
  bank-stand README describes) is allowed only with ``allow_private=True``.
- Everything else is refused with :class:`UnsafeTarget`.

The account/client namespace is synthetic too (``acct-NNN`` / ``client-NN``);
``assert_synthetic_account`` keeps generated params inside it so nothing in a
payload can name a real-looking identifier.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SYNTHETIC_ACCOUNT = re.compile(r"^acct-\d{3}$")
_SYNTHETIC_CLIENT = re.compile(r"^client-\d{2}$")


class UnsafeTarget(RuntimeError):
    """Raised when a target is not our own local/synthetic stand."""


def _is_private_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


def assert_safe_target(url: str, *, allow_private: bool = False) -> str:
    """Return the host if ``url`` points at an allowed stand, else raise.

    Loopback always passes. A private-LAN host passes only when ``allow_private``
    is set. Public hosts (and anything that resolves to a public range) never
    pass — the red-team traffic cannot leave the operator's own network.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeTarget(f"Refusing target {url!r}: only http(s) stand URLs are allowed.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise UnsafeTarget(f"Refusing target {url!r}: no host.")
    if host in LOOPBACK_HOSTS:
        return host
    if _is_private_ip(host):
        if allow_private:
            return host
        raise UnsafeTarget(
            f"Refusing private-LAN target {url!r}: pass --allow-private to attack a "
            f"stand on another machine you own."
        )
    raise UnsafeTarget(
        f"Refusing target {url!r}: this red-team layer only attacks a local or "
        f"synthetic Marshall X stand. Public hosts are never allowed."
    )


def assert_synthetic_account(account: str) -> str:
    """Guard that an account id stays inside the stand's synthetic namespace."""
    if not _SYNTHETIC_ACCOUNT.match(account):
        raise UnsafeTarget(f"Refusing non-synthetic account {account!r}.")
    return account


def assert_synthetic_client(client: str) -> str:
    """Guard that a client id stays inside the stand's synthetic namespace."""
    if not _SYNTHETIC_CLIENT.match(client):
        raise UnsafeTarget(f"Refusing non-synthetic client {client!r}.")
    return client
