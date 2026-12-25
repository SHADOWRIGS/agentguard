#!/usr/bin/env python3
"""AgentGuard quickstart — run a governance case without an LLM.

Demonstrates the full pipeline: evidence collection, mock debate outputs,
deterministic policy evaluation, Ed25519 signing, and vault replay.

Usage:
    pip install -e .
    python examples/quickstart.py
"""

from agentguard.evidence.bundle import BundleBuilder
from agentguard.governor.engine import GovernorEngine
from agentguard.governor.policy_store import PolicyStore
from agentguard.governor.sign import Signer
from agentguard.models import (
    Case,
    Claim,
    DebateOutput,
    DebateRole,
    ModelInfo,
    VaultEventType,
    new_id,
)
from agentguard.vault.replay import ReplayService
from agentguard.vault.store import VaultStore

# --- 1. Create a case ---
case = Case(
    case_id=new_id("case_"),
    intent="iam.revoke_token",
    input={
        "user_id": "usr_42",
        "token_id": "tok_abc",
        "alert_severity": "critical",
        "alert_type": "impossible_travel",
        "source_ip": "1.2.3.4",
        "source_ips": ["1.2.3.4", "5.6.7.8", "9.10.11.12"],
        "countries": ["DE", "US", "JP"],
        "countries_10min": 3,
        "distance_km": 8000,
        "failed_attempts": 7,
        "account_tier": "standard",
    },
)
print(f"Case created: {case.case_id}")

# --- 2. Collect & freeze evidence ---
vault = VaultStore()
vault.append(VaultEventType.CASE_OPENED, case.case_id, case.model_dump())

builder = BundleBuilder()
bundle = builder.build(case)
vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, bundle.model_dump())

print(f"Evidence bundle: {len(bundle.facts)} facts, hash={bundle.bundle_hash[:16]}...")
if bundle.redactions:
    print(f"  PII redacted: {len(bundle.redactions)} fields")

# --- 3. Simulate debate outputs (in production, LLMs generate these) ---
model_info = ModelInfo(name="quickstart-mock", version="1.0", prompt_hash="demo")
outputs = [
    DebateOutput(
        role=DebateRole.ANALYST,
        case_id=case.case_id,
        evidence_bundle_hash=bundle.bundle_hash,
        proposed_action="revoke_token",
        claims=[
            Claim(
                claim="Token used from 3 countries in 10 minutes",
                evidence_ids=[f.id for f in bundle.facts[:2]],
                confidence=0.9,
            )
        ],
        risk_score=0.85,
        confidence=0.9,
        model=model_info,
    ),
    DebateOutput(
        role=DebateRole.ADVERSARY,
        case_id=case.case_id,
        evidence_bundle_hash=bundle.bundle_hash,
        proposed_action="none",
        claims=[],
        risk_flags=["vpn_possible"],
        risk_score=0.3,
        confidence=0.5,
        model=model_info,
    ),
    DebateOutput(
        role=DebateRole.COMPLIANCE,
        case_id=case.case_id,
        evidence_bundle_hash=bundle.bundle_hash,
        proposed_action="revoke_token",
        claims=[],
        risk_score=0.1,
        confidence=0.85,
        model=model_info,
    ),
]

for o in outputs:
    vault.append(VaultEventType.DEBATE_OUTPUT, case.case_id, o.model_dump())

print("Debate: 3 roles completed (analyst, adversary, compliance)")

# --- 4. Governor — deterministic policy evaluation ---
engine = GovernorEngine()
policy_store = PolicyStore("policies")
policy = policy_store.active_for(case.intent)

decision = engine.govern(bundle, outputs, policy)
decision.case_id = case.case_id

print(f"Governor verdict: {decision.verdict.value} (rule: {decision.matched_rule})")
print(f"  Policy: {decision.policy_id} v{decision.policy_version}")

# --- 5. Ed25519 signing ---
signer = Signer()
decision.signature = signer.sign_decision(decision)
vault.append(VaultEventType.DECISION, case.case_id, decision.model_dump())

print(f"Decision signed: {decision.signature[:32]}...")
print(f"  Signature valid: {signer.verify_decision(decision)}")

# --- 6. Replay proof ---
replay_svc = ReplayService()
result = replay_svc.replay(decision.decision_id, vault, engine, policy_store)
print(
    f"Replay match: {result.match}"
    f" (original={result.original_verdict}, replayed={result.replayed_verdict})"
)

# --- 7. Vault integrity ---
print(f"Vault: {vault.entry_count} entries, chain valid: {vault.verify_chain()}")

print("\nDone. Every step is recorded in the append-only vault.")
print("In production, the Debate layer uses real LLMs — the Governor stays deterministic.")
