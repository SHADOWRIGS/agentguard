"""Agent Factory settings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class FactorySettings:
    boss_approval_required: bool = True
    max_emails_per_day: int = 10
    target_region: str = "EU"
    target_industry: list[str] = field(
        default_factory=lambda: ["fintech", "insurtech", "regtech"]
    )
    pack_price_eur: float = 79.0
    pilot_price_eur: float = 4900.0
    platform_price_eur: float = 2500.0
    gumroad_enabled: bool = True
    linkedin_enabled: bool = True
    email_provider: str = "manual"
    log_level: str = os.getenv("AF_LOG_LEVEL", "INFO")
