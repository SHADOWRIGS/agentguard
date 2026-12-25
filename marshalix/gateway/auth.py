"""API-key authentication for the gateway.

Every ``/api`` route depends on :func:`require_api_key`. Keys are read from
``MARSHALIX_API_KEYS`` (comma-separated) via settings. If no keys are
configured the gateway runs open — intended only for local development; a
startup warning is logged and production deployments must set keys.
"""

from __future__ import annotations

import hmac
import logging

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from marshalix.config import get_settings

logger = logging.getLogger(__name__)


def require_api_key(x_api_key: str | None = Header(default=None)) -> str:
    """FastAPI dependency: accept the request only with a valid API key.

    When no keys are configured, the request is allowed (dev mode). When keys
    are configured, a matching ``X-API-Key`` header is required. Comparison is
    constant-time to avoid leaking key material through timing.
    """
    keys = get_settings().api_keys
    if not keys:
        return "anonymous"
    if x_api_key and any(hmac.compare_digest(x_api_key, k) for k in keys):
        return x_api_key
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
        headers={"WWW-Authenticate": 'Basic realm="Marshalix"'},
    )
