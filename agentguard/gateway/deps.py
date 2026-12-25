"""Dependency injection — singleton instances of all AgentGuard components."""

from __future__ import annotations

import os
from pathlib import Path

from agentguard.client import GovernorClient
from agentguard.config import get_settings
from agentguard.debate.orchestrator import DebateOrchestrator
from agentguard.evidence.collector import EvidenceCollector
from agentguard.executor.engine import ExecutionEngine
from agentguard.governor.dsl import load_policies_dir
from agentguard.governor.engine import GovernorEngine
from agentguard.vault.store import VaultStore

_vault: VaultStore | None = None
_evidence: EvidenceCollector | None = None
_debate: DebateOrchestrator | None = None
_governor: GovernorEngine | None = None
_executor: ExecutionEngine | None = None


def get_remote_governor() -> GovernorClient | None:
    """Client for the Governor service, or None in single-process mode."""
    settings = get_settings()
    if not settings.governor_url:
        return None
    return GovernorClient(settings.governor_url, settings.governor_api_key)


def _refuse_if_remote(component: str) -> None:
    if get_settings().governor_url:
        raise RuntimeError(f"{component} lives in the Governor service, not in the gateway")


def _policies_dir() -> str:
    return os.environ.get(
        "AGENTGUARD_POLICIES_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "policies"),
    )


def get_vault() -> VaultStore:
    global _vault
    _refuse_if_remote("the vault")
    if _vault is None:
        _vault = VaultStore(get_settings().vault_path)
    return _vault


def get_evidence() -> EvidenceCollector:
    global _evidence
    if _evidence is None:
        _evidence = EvidenceCollector()
    return _evidence


def get_debate() -> DebateOrchestrator:
    global _debate
    if _debate is None:
        _debate = DebateOrchestrator(use_llm=get_settings().use_llm)
    return _debate


def get_governor() -> GovernorEngine:
    global _governor
    _refuse_if_remote("policy evaluation")
    if _governor is None:
        policies = load_policies_dir(_policies_dir())
        _governor = GovernorEngine(policies=policies)
    return _governor


def get_executor() -> ExecutionEngine:
    global _executor
    _refuse_if_remote("tool execution")
    if _executor is None:
        dry_run = os.environ.get("AGENTGUARD_DRY_RUN", "true").lower() in ("true", "1", "yes")
        _executor = ExecutionEngine(
            dry_run=dry_run, signing_key=get_settings().signing_key.encode()
        )
    return _executor


def reset_all() -> None:
    global _vault, _evidence, _debate, _governor, _executor
    _vault = _evidence = _debate = _governor = _executor = None
