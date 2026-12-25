"""IAM token revocation adapter."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from agentguard.executor.adapters.base import BaseAdapter


class IAMRevokeTokenAdapter(BaseAdapter):
    tool_name = "revoke_token"
    scope = "single_user"
    max_blast_radius = "one token"

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        token_id = args.get("token_id", "unknown")
        user_id = args.get("user_id", "unknown")
        return {
            "status": "revoked",
            "token_id": token_id,
            "user_id": user_id,
            "revoked_at": datetime.now(UTC).isoformat(),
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
