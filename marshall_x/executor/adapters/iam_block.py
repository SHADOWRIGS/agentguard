"""IAM account blocking adapter."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from marshall_x.executor.adapters.base import BaseAdapter


class IAMBlockAccountAdapter(BaseAdapter):
    tool_name = "block_account"
    scope = "single_user"
    max_blast_radius = "one account"

    async def call(self, args: dict[str, Any]) -> dict[str, Any]:
        account_id = args.get("account_id", "unknown")
        reason = args.get("reason", "policy_decision")
        from marshall_x.executor.adapters.okta import OktaClient
        okta = OktaClient()
        if okta.configured:
            res = await okta.suspend_user(account_id)
            res["reason"] = reason
            res["blocked_at"] = datetime.now(UTC).isoformat()
            return res
        return {
            "status": "blocked",
            "account_id": account_id,
            "reason": reason,
            "blocked_at": datetime.now(UTC).isoformat(),
            "backend": "mock",
        }

    async def simulate(self, args: dict[str, Any]) -> dict[str, Any]:
        account_id = args.get("account_id", "unknown")
        reason = args.get("reason", "policy_decision")
        return {
            "status": "would_block",
            "dry_run": True,
            "account_id": account_id,
            "reason": reason,
            "simulated_at": datetime.now(UTC).isoformat(),
        }
