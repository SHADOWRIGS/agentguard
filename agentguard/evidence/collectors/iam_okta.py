"""IAM collector — provides account profile, session and token facts (synthetic for MVP)."""

from __future__ import annotations

from datetime import datetime, timezone

from agentguard.models import Fact


class IAMCollector:
    """Returns synthetic IAM data as Facts for the MVP."""

    async def collect(self, user_id: str, config: dict | None = None) -> list[Fact]:
        now = datetime.now(timezone.utc).isoformat()
        facts: list[Fact] = []

        facts.append(Fact(
            type="account_profile",
            value={
                "user_id": user_id,
                "tier": config.get("tier", "standard") if config else "standard",
                "status": config.get("status", "active") if config else "active",
                "mfa_enabled": config.get("mfa_enabled", True) if config else True,
                "created_at": config.get("created_at", "2024-01-15T00:00:00Z") if config else "2024-01-15T00:00:00Z",
            },
            provenance="iam_okta.account_profile",
        ))

        facts.append(Fact(
            type="session_history",
            value={
                "user_id": user_id,
                "active_sessions": config.get("active_sessions", 2) if config else 2,
                "last_login": config.get("last_login", now) if config else now,
                "failed_attempts_24h": config.get("failed_attempts_24h", 0) if config else 0,
            },
            provenance="iam_okta.session_history",
        ))

        facts.append(Fact(
            type="token_list",
            value={
                "user_id": user_id,
                "tokens": config.get("tokens", [
                    {"token_id": "tok_abc123", "issued_at": now, "scope": "read:profile"},
                ]) if config else [{"token_id": "tok_abc123", "issued_at": now, "scope": "read:profile"}],
            },
            provenance="iam_okta.token_list",
        ))

        return facts
