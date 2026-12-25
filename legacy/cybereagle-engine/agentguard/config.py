"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os


class Settings:
    def __init__(self) -> None:
        self.model_base_url: str = os.environ.get(
            "AGENTGUARD_MODEL_URL", "http://localhost:11434/v1"
        )
        self.model_name: str = os.environ.get("AGENTGUARD_MODEL_NAME", "llama3.1")
        self.model_temperature: float = float(os.environ.get("AGENTGUARD_TEMPERATURE", "0.1"))
        self.dry_run: bool = os.environ.get("AGENTGUARD_DRY_RUN", "true").lower() == "true"
        self.policies_dir: str = os.environ.get("AGENTGUARD_POLICIES_DIR", "policies")
        self.anchor_interval: int = int(os.environ.get("AGENTGUARD_ANCHOR_INTERVAL", "100"))
        self.escalate_sla_seconds: int = int(os.environ.get("AGENTGUARD_ESCALATE_SLA", "3600"))
        self.debate_conflict_threshold: float = float(
            os.environ.get("AGENTGUARD_CONFLICT_THRESHOLD", "0.5")
        )
        self.max_evidence_rounds: int = 2


settings = Settings()
