"""Dependency injection — singleton instances of all Marshalix components."""

from __future__ import annotations

import os
from pathlib import Path

from marshalix.config import assert_live_mode_secure, get_settings
from marshalix.debate.orchestrator import DebateOrchestrator
from marshalix.evidence.collector import EvidenceCollector
from marshalix.executor.engine import ExecutionEngine
from marshalix.governor.dsl import load_policies_dir
from marshalix.governor.engine import GovernorEngine
from marshalix.vault.store import VaultStore

_vault: VaultStore | None = None
_evidence: EvidenceCollector | None = None
_debate: DebateOrchestrator | None = None
_governor: GovernorEngine | None = None
_executor: ExecutionEngine | None = None


def _policies_dir() -> str:
    return os.environ.get(
        "MARSHALIX_POLICIES_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "policies"),
    )


def get_vault() -> VaultStore:
    global _vault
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
    if _governor is None:
        policies = load_policies_dir(_policies_dir())
        _governor = GovernorEngine(policies=policies)
    return _governor


def get_executor() -> ExecutionEngine:
    global _executor
    if _executor is None:
        settings = get_settings()
        # H1 / audit F-02: fail-closed on insecure live config, and sign/verify
        # with the SAME configured key (the gateway signs with this key too).
        assert_live_mode_secure(settings)
        _executor = ExecutionEngine(
            dry_run=settings.dry_run,
            signing_key=settings.signing_key.encode(),
        )
    return _executor


def reset_all() -> None:
    global _vault, _evidence, _debate, _governor, _executor
    _vault = _evidence = _debate = _governor = _executor = None
