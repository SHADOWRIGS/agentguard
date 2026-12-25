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

import httpx

from marshalix.config import get_settings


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
        url = f"{self.base_url}/api/v1/users/{user_id}/sessions"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.delete(url, headers=self._headers())
        return {"status": "revoked" if r.status_code < 300 else "error",
                "http_status": r.status_code, "user_id": user_id, "backend": "okta"}

    async def suspend_user(self, user_id: str) -> dict[str, Any]:
        url = f"{self.base_url}/api/v1/users/{user_id}/lifecycle/suspend"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.post(url, headers=self._headers())
        return {"status": "blocked" if r.status_code < 300 else "error",
                "http_status": r.status_code, "user_id": user_id, "backend": "okta"}
