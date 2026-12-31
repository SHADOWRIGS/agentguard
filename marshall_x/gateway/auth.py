"""API-key authentication for the gateway.

Every ``/api`` route depends on :func:`require_api_key`. Keys are read from
``MARSHALL_X_API_KEYS`` (comma-separated) via settings. If no keys are
configured the gateway runs open — intended only for local development; a
startup warning is logged and production deployments must set keys.
"""

from __future__ import annotations

import hashlib
import hmac
import logging

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from marshall_x.config import get_settings

logger = logging.getLogger(__name__)

_basic_identity = HTTPBasic(auto_error=False)


def _key_identity(presented: str | None) -> str:
    """A stable, non-secret identity label derived ONLY from the presented key.

    This is the identity of record for every authorization decision — who
    submitted a case, who approved it, dual-control distinctness. It is bound to
    the *key* (a cryptographic secret the caller proved possession of), never to
    a caller-supplied name: an HTTP Basic *username* is attacker-chosen, so one
    key behind two usernames must not read as two distinct principals (that
    would defeat four-eyes and the submitter≠approver rule). The raw key is
    never stored — only a short digest."""
    if presented:
        return "key:" + hashlib.sha256(presented.encode()).hexdigest()[:8]
    return "anonymous"


def _present_key(x_api_key: str | None, credentials: HTTPBasicCredentials | None) -> str | None:
    if x_api_key:
        return x_api_key
    if credentials and credentials.password:
        return credentials.password
    return None


def require_principal(
    x_api_key: str | None = Header(default=None),
    credentials: HTTPBasicCredentials | None = Depends(_basic_identity),
) -> str:
    """Authenticate (like require_api_key) and return the principal's identity
    label — bound to the key, never a name taken from the request body or the
    Basic-auth username."""
    settings = get_settings()
    presented = _present_key(x_api_key, credentials)
    ident = _key_identity(presented)
    if not settings.api_keys:
        return ident  # dev mode: open, everyone is "anonymous"
    if presented and any(hmac.compare_digest(presented, k) for k in settings.api_keys):
        return ident
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid API key",
        headers={"WWW-Authenticate": "API-Key"},
    )


def require_approver(
    x_api_key: str | None = Header(default=None),
    credentials: HTTPBasicCredentials | None = Depends(_basic_identity),
) -> str:
    """Authorize an approver and return their identity label. When
    MARSHALL_X_APPROVER_KEYS is set, the presented key must be one of them
    (segregation of duties); otherwise any valid API key may approve. The
    returned identity is bound to the key, so dual-control distinctness and the
    submitter≠approver rule cannot be spoofed with a chosen Basic username."""
    settings = get_settings()
    presented = _present_key(x_api_key, credentials)
    ident = _key_identity(presented)
    if settings.approver_keys:
        if presented and any(hmac.compare_digest(presented, k) for k in settings.approver_keys):
            return ident
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="An approver key is required to resolve approvals",
            headers={"WWW-Authenticate": "API-Key"},
        )
    # No dedicated approver keys: fall back to ordinary API-key auth.
    if not settings.api_keys:
        return ident
    if presented and any(hmac.compare_digest(presented, k) for k in settings.api_keys):
        return ident
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid API key",
        headers={"WWW-Authenticate": "API-Key"},
    )


def require_confirmer(
    x_api_key: str | None = Header(default=None),
    credentials: HTTPBasicCredentials | None = Depends(_basic_identity),
) -> str:
    """Authorize someone to confirm a held (CONFIRM) plan: a confirm key, or else an
    approver. The identity is bound to the key, like for approvers, so the
    submitter-may-not-confirm rule cannot be dodged with a chosen username."""
    settings = get_settings()
    presented = _present_key(x_api_key, credentials)
    if settings.confirm_keys and presented and any(
        hmac.compare_digest(presented, k) for k in settings.confirm_keys
    ):
        return _key_identity(presented)
    return require_approver(x_api_key, credentials)


def caller_tenant(
    x_api_key: str | None = Header(default=None),
    credentials: HTTPBasicCredentials | None = Depends(_basic_identity),
) -> str | None:
    """Tenant isolation (H7). Returns the tenant the caller's key is scoped to,
    or None when tenant scoping is off (no MARSHALL_X_TENANT_KEYS → single-tenant
    / dev). When scoping IS on, a key that maps to no tenant is rejected (403,
    fail closed) so an unmapped key can't read every tenant's cases."""
    settings = get_settings()
    if not settings.tenant_keys:
        return None
    presented = _present_key(x_api_key, credentials)
    if presented:
        for key, tenant in settings.tenant_keys.items():
            if hmac.compare_digest(presented, key):
                return tenant
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="API key is not scoped to any tenant",
        headers={"WWW-Authenticate": "API-Key"},
    )


def require_api_key(
    x_api_key: str | None = Header(default=None),
    credentials: HTTPBasicCredentials | None = Depends(_basic_identity),
) -> str:
    """FastAPI dependency: accept the request only with a valid API key.

    When no keys are configured, the request is allowed (dev mode). When keys
    are configured, a matching key is required: in ``X-API-Key``, or as the
    password of the console's Basic login, as ``require_principal`` accepts it.
    Comparison is constant-time to avoid leaking key material through timing.
    """
    keys = get_settings().api_keys
    if not keys:
        return "anonymous"
    presented = _present_key(x_api_key, credentials)
    if presented and any(hmac.compare_digest(presented.encode(), k.encode()) for k in keys):
        return presented
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid API key",
        headers={"WWW-Authenticate": "API-Key"},
    )


_basic = HTTPBasic(auto_error=False)


def require_console_login(
    credentials: HTTPBasicCredentials | None = Depends(_basic),
) -> str:
    """Browser login for the console: any user name, an API key as the password."""
    keys = get_settings().api_keys
    if not keys:
        return "anonymous"
    supplied = credentials.password.encode() if credentials else b""
    if supplied and any(hmac.compare_digest(supplied, k.encode()) for k in keys):
        return credentials.username
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Console login required",
        headers={"WWW-Authenticate": 'Basic realm="Marshall X"'},
    )
