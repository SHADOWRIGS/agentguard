"""Dependency injection — singleton instances of all Marshall X components."""

from __future__ import annotations

import os
from pathlib import Path

from marshall_x.config import assert_live_mode_secure, get_settings
from marshall_x.debate.orchestrator import DebateOrchestrator
from marshall_x.evidence.collector import EvidenceCollector
from marshall_x.executor.engine import ExecutionEngine
from marshall_x.governor.dsl import load_policies_dir
from marshall_x.governor.engine import GovernorEngine
from marshall_x.vault.store import VaultStore

_vault: VaultStore | None = None
_evidence: EvidenceCollector | None = None
_debate: DebateOrchestrator | None = None
_governor: GovernorEngine | None = None
_executor: ExecutionEngine | None = None
_velocity = None


def _policies_dir() -> str:
    return os.environ.get(
        "MARSHALL_X_POLICIES_DIR",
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
        _governor = GovernorEngine(
            policies=policies,
            role_conflict_threshold=get_settings().role_conflict_threshold,
        )
        # Versions published from the console live in the vault (hash-chained);
        # the newest one of each policy wins over the file it started from.
        from marshall_x.governor.policy_store import apply_published

        apply_published(_governor, get_vault())
    return _governor


def get_executor() -> ExecutionEngine:
    global _executor
    if _executor is None:
        settings = get_settings()
        # H1 / audit F-02: fail-closed on insecure live config, and sign/verify
        # with the SAME configured key (the gateway signs with this key too).
        assert_live_mode_secure(settings)
        signing_key: object
        if settings.signing_algo == "ed25519":
            # Private key held server-side only; the gateway signs and the
            # executor verifies (public half derived) in this same process.
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )

            signing_key = Ed25519PrivateKey.from_private_bytes(
                bytes.fromhex(settings.ed25519_private_key)
            )
        else:
            signing_key = settings.signing_key.encode()
        # Durable idempotency next to a durable vault: a step that ran is not run
        # again after a restart or by another replica sharing the file (SEC-03).
        idem_path = (
            None if settings.vault_path in ("", ":memory:")
            else settings.vault_path + ".idempotency"
        )
        _executor = ExecutionEngine(
            dry_run=settings.dry_run,
            signing_key=signing_key,
            idempotency_path=idem_path,
        )
    return _executor


def reset_all() -> None:
    global _vault, _evidence, _debate, _governor, _executor, _velocity
    _vault = _evidence = _debate = _governor = _executor = _velocity = None
    from marshall_x.gateway import app as _app  # replay cache lives with the route

    _app._REPLAY = None


def get_velocity():
    """Velocity guard singleton, or None when no rules are configured."""
    global _velocity
    rules = get_settings().velocity_rules
    if not rules:
        return None
    if _velocity is None:
        from marshall_x.guards import VelocityGuard, parse_velocity_rules

        _velocity = VelocityGuard(parse_velocity_rules(rules))
    return _velocity
