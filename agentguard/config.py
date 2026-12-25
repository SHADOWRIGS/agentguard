"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class Settings:
    dry_run: bool = True
    signing_key: str = "agentguard-dev-key"
    policies_dir: str = "policies"
    log_level: str = "INFO"
    role_conflict_threshold: float = 0.5
    # Durable audit vault. ":memory:" is an isolated in-process vault (tests,
    # ephemeral demos); set a file path in production so the trail survives restarts.
    vault_path: str = ":memory:"
    # API keys accepted on /api (comma-separated). Empty = auth disabled (dev only).
    api_keys: tuple[str, ...] = ()
    # Human-approval SLA for ESCALATE: overdue approvals resolve to DENY.
    approval_sla_seconds: int = 86400
    # Debate: use a live OpenAI-compatible model, or the deterministic offline stub.
    use_llm: bool = False
    # Governor as a separate service. When the URL is set, this process holds no
    # policies, signing key, vault or tools: it can only ask the Governor.
    governor_url: str = ""
    governor_api_key: str = ""
    model_base_url: str = "http://localhost:11434/v1"
    model_name: str = "qwen2.5:14b"
    model_temperature: float = 0.1


def _split_keys(raw: str) -> tuple[str, ...]:
    return tuple(k.strip() for k in raw.split(",") if k.strip())


def load_settings() -> Settings:
    return Settings(
        dry_run=os.environ.get("AGENTGUARD_DRY_RUN", "true").lower() in ("true", "1", "yes"),
        signing_key=os.environ.get("AGENTGUARD_SIGNING_KEY", "agentguard-dev-key"),
        policies_dir=os.environ.get("AGENTGUARD_POLICIES_DIR", "policies"),
        log_level=os.environ.get("AGENTGUARD_LOG_LEVEL", "INFO"),
        role_conflict_threshold=float(
            os.environ.get("AGENTGUARD_ROLE_CONFLICT_THRESHOLD", "0.5")
        ),
        vault_path=os.environ.get("AGENTGUARD_VAULT_PATH", ":memory:"),
        api_keys=_split_keys(os.environ.get("AGENTGUARD_API_KEYS", "")),
        approval_sla_seconds=int(os.environ.get("AGENTGUARD_APPROVAL_SLA_SECONDS", "86400")),
        use_llm=os.environ.get("AGENTGUARD_USE_LLM", "false").lower() in ("true", "1", "yes"),
        governor_url=os.environ.get("AGENTGUARD_GOVERNOR_URL", "").rstrip("/"),
        governor_api_key=os.environ.get("AGENTGUARD_GOVERNOR_API_KEY", ""),
        model_base_url=os.environ.get("AGENTGUARD_MODEL_BASE_URL", "http://localhost:11434/v1"),
        model_name=os.environ.get("AGENTGUARD_MODEL_NAME", "qwen2.5:14b"),
        model_temperature=float(os.environ.get("AGENTGUARD_MODEL_TEMPERATURE", "0.1")),
    )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings
