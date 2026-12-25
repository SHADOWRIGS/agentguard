"""Okta adapter — stubbed for MVP, real integration in v0.2."""

from __future__ import annotations

import logging
from typing import Any

from agentguard.models import utcnow

logger = logging.getLogger(__name__)


class OktaAdapter:
    """Adapter for Okta IAM operations.

    MVP: all calls are stubbed.  Real HTTP calls will use httpx
    with a per-adapter service account (least privilege).
    """

    def __init__(self, base_url: str = "", api_token: str = "") -> None:
        self.base_url = base_url
        self.api_token = api_token

    def call(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        self._validate_args(tool_name, args)
        logger.info("okta.call tool=%s user=%s", tool_name, args.get("user_id"))
        return {
            "status": "executed",
            "tool": tool_name,
            "args": args,
            "timestamp": utcnow().isoformat(),
        }

    def simulate(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        self._validate_args(tool_name, args)
        logger.info("okta.simulate tool=%s user=%s", tool_name, args.get("user_id"))
        return {
            "status": "simulated",
            "would_execute": tool_name,
            "args": args,
            "timestamp": utcnow().isoformat(),
        }

    @staticmethod
    def _validate_args(tool_name: str, args: dict[str, Any]) -> None:
        if tool_name == "revoke_token":
            for field in ("user_id", "token_id", "reason"):
                if field not in args:
                    raise ValueError(f"revoke_token requires '{field}'")
        elif tool_name == "block_account":
            for field in ("user_id", "reason"):
                if field not in args:
                    raise ValueError(f"block_account requires '{field}'")
        else:
            raise ValueError(f"Unknown tool for OktaAdapter: {tool_name}")
