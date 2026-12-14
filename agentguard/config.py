"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class Settings:
    dry_run: bool = True
    signing_key: str = "agentguard-dev-key"
    policies_dir: str = "policies"
    log_level: str = "INFO"
    role_conflict_threshold: float = 0.5


def load_settings() -> Settings:
    return Settings(
        dry_run=os.environ.get("AGENTGUARD_DRY_RUN", "true").lower() in ("true", "1", "yes"),
        signing_key=os.environ.get("AGENTGUARD_SIGNING_KEY", "agentguard-dev-key"),
        policies_dir=os.environ.get("AGENTGUARD_POLICIES_DIR", "policies"),
        log_level=os.environ.get("AGENTGUARD_LOG_LEVEL", "INFO"),
        role_conflict_threshold=float(
            os.environ.get("AGENTGUARD_ROLE_CONFLICT_THRESHOLD", "0.5")
        ),
    )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings
