"""Shared test fixtures for Marshall X."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from marshall_x.debate.orchestrator import DebateOrchestrator
from marshall_x.evidence.bundle import EvidenceCollector
from marshall_x.executor.engine import ExecutionEngine
from marshall_x.governor.dsl import load_policy, Policy
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import Case, EvidenceBundle, Fact, Role
from marshall_x.vault.store import VaultStore

FIXTURES_DIR = Path(__file__).parent / "fixtures"
POLICIES_DIR = Path(__file__).parent.parent / "policies"


@pytest.fixture
def vault() -> VaultStore:
    return VaultStore()


@pytest.fixture
def evidence_collector() -> EvidenceCollector:
    return EvidenceCollector()


@pytest.fixture
def debate() -> DebateOrchestrator:
    return DebateOrchestrator()


@pytest.fixture
def policy() -> Policy:
    return load_policy(POLICIES_DIR / "POL-IAM-007.yaml")


@pytest.fixture
def governor(policy: Policy) -> GovernorEngine:
    return GovernorEngine(policies={policy.policy_id: policy})


@pytest.fixture
def executor() -> ExecutionEngine:
    return ExecutionEngine(dry_run=True)


@pytest.fixture
def suspicious_input() -> dict:
    with open(FIXTURES_DIR / "suspicious_token_input.json") as f:
        return json.load(f)


@pytest.fixture
def suspicious_case(suspicious_input: dict) -> Case:
    return Case(intent="revoke_token", input=suspicious_input)


@pytest.fixture
def suspicious_bundle(evidence_collector: EvidenceCollector, suspicious_case: Case) -> EvidenceBundle:
    return evidence_collector.collect(suspicious_case)


@pytest.fixture
def travel_input() -> dict:
    return {
        "intent": "revoke_token",
        "auth_log": {"failed_attempts": 1, "ip_addresses": ["10.0.0.1"]},
        "geoip": {"countries_10min": 1, "countries": ["DE"], "distance_km": 200},
        "siem_alert": {"severity": "low", "rule": "login_anomaly"},
        "account_profile": {"tier": "standard", "mfa_enabled": True},
    }


@pytest.fixture
def privileged_input() -> dict:
    return {
        "intent": "revoke_token",
        "auth_log": {"failed_attempts": 2, "ip_addresses": ["10.0.0.1"]},
        "geoip": {"countries_10min": 2, "countries": ["US", "CA"], "distance_km": 3000},
        "siem_alert": {"severity": "high", "rule": "impossible_travel"},
        "account_profile": {"tier": "privileged", "mfa_enabled": True},
    }
