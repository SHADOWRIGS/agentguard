"""IAM token revocation adapter."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from marshall_x.executor.adapters.base import BaseAdapter


class IAMRevokeTokenAdapter(BaseAdapter):
    tool_name = "revoke_token"
    scope = "single_user"
    # Honest blast radius: the real Okta backend revokes ALL of the user's
    # active sessions (Okta exposes no per-token revoke on the session API).
    max_blast_radius = "all active sessions for one user"

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        token_id = args.get("token_id", "unknown")
        user_id = args.get("user_id", "unknown")
        from marshall_x.executor.adapters.okta import OktaClient
        okta = OktaClient()
        if okta.configured:
            res = await okta.revoke_sessions(user_id)
            res["token_id"] = token_id
            res["revoked_at"] = datetime.now(UTC).isoformat()
            return res
        return {
            "status": "revoked",
            "token_id": token_id,
            "user_id": user_id,
            "revoked_at": datetime.now(UTC).isoformat(),
            "backend": "mock",
        }

    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]:
        token_id = args.get("token_id", "unknown")
        user_id = args.get("user_id", "unknown")
        return {
            "status": "would_revoke",
            "dry_run": True,
            "token_id": token_id,
            "user_id": user_id,
            "simulated_at": datetime.now(UTC).isoformat(),
        }
