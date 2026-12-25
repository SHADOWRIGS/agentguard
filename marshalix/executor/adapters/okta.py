"""Okta connector — real IAM actions over Okta's management API.

This is the first real (non-mock) connector. It is used by the IAM adapters
when ``MARSHALIX_OKTA_URL`` is configured; without it the adapters stay in mock
mode so pilots can run dry-run safely before touching a live directory.

Endpoints used (Okta Management API):
- revoke a user's sessions:  DELETE /api/v1/users/{userId}/sessions
- suspend (block) a user:    POST   /api/v1/users/{userId}/lifecycle/suspend
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from marshalix.config import get_settings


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

    async def revoke_sessions(self, user_id: str) -> dict[str, Any]:
        url = okta_sessions_url(self.base_url, user_id)
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.delete(url, headers=self._headers())
        # Okta's session API is user-scoped: this ends ALL of the user's active
        # sessions, not one token. Say so plainly so the blast radius is honest.
        return {"status": "revoked" if r.status_code < 300 else "error",
                "http_status": r.status_code, "user_id": user_id, "backend": "okta",
                "scope": "all_user_sessions"}

    async def suspend_user(self, user_id: str) -> dict[str, Any]:
        url = okta_suspend_url(self.base_url, user_id)
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.post(url, headers=self._headers())
        return {"status": "blocked" if r.status_code < 300 else "error",
                "http_status": r.status_code, "user_id": user_id, "backend": "okta"}
