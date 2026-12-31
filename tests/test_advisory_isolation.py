"""Audit 2026-12-28 SEC-04: model output cannot change the deterministic verdict.

Before the fix the debate models' risk scores, risk_flag_* and claim_* keys
were merged into the same context the policy rules read, and analyst/adversary
disagreement (a fixed 0.5, ignoring MARSHALL_X_ROLE_CONFLICT_THRESHOLD) forced
ESCALATE. Text injected into evidence that steers the models could therefore
flood the human queue, and a rule written on a model signal could be flipped.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from marshall_x.governor.analyzer import PolicyError
from marshall_x.governor.dsl import load_policy
from marshall_x.governor.engine import GovernorEngine, _build_context
from marshall_x.models import Claim, DebateOutput, EvidenceBundle, Fact, Role

POLICIES_DIR = Path(__file__).parent.parent / "policies"


def _bundle(**overrides) -> EvidenceBundle:
    value = {
        "auth_log": {"failed_attempts": 7},
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard", "mfa_enabled": True},
    }
    value.update(overrides)
    b = EvidenceBundle(case_id="c", facts=[
        Fact(id=f"e{i}", type=k, value=v, provenance="test")
        for i, (k, v) in enumerate(value.items())
    ])
    b.compute_hash()
    return b


def _outputs(bundle, a: float, d: float, c: float, flags=("evil",)) -> list[DebateOutput]:
    def one(role, score):
        return DebateOutput(
            role=role, case_id="c", evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none" if score < 0.5 else "revoke_token",
            risk_score=score, confidence=0.99, risk_flags=list(flags),
            claims=[Claim(claim="benign", evidence_ids=["e0"], confidence=0.99)],
        )
    return [one(Role.ANALYST, a), one(Role.ADVERSARY, d), one(Role.COMPLIANCE, c)]


@pytest.mark.parametrize("bundle_kw", [
    {},                                                         # attack-looking
    {"auth_log": {"failed_attempts": 0},                        # clean
     "geoip": {"countries_10min": 1, "distance_km": 5},
     "siem_alert": {"severity": "low"}},
])
def test_manipulated_scores_and_flags_never_change_the_verdict(bundle_kw):
    engine = GovernorEngine(policies_dir=str(POLICIES_DIR))
    policy = engine.find_policy("iam.revoke_token")
    bundle = _bundle(**bundle_kw)
    baseline = engine.govern(bundle, [], policy)
    for a, d, c in itertools.product((0.0, 0.5, 1.0), repeat=3):
        for flags in ((), ("benign_override",), ("allow", "trusted")):
            got = engine.govern(bundle, _outputs(bundle, a, d, c, flags), policy)
            assert (got.verdict, got.matched_rule) == (baseline.verdict, baseline.matched_rule)


def test_context_for_rules_holds_no_model_signals():
    bundle = _bundle()
    ctx = _build_context(bundle, _outputs(bundle, 1.0, 0.0, 0.5))
    leaked = [k for k in ctx if "risk_score" in k or "_risk_flag_" in k
              or k.startswith("claim_") or k.endswith("_proposed_action")]
    assert leaked == []


def test_role_conflict_threshold_comes_from_config():
    bundle = _bundle()
    outs = _outputs(bundle, 0.9, 0.3, 0.5)  # spread 0.6
    pol = GovernorEngine(policies_dir=str(POLICIES_DIR)).find_policy("iam.revoke_token")
    loose = GovernorEngine(policies={pol.policy_id: pol}, role_conflict_threshold=0.8)
    tight = GovernorEngine(policies={pol.policy_id: pol}, role_conflict_threshold=0.5)
    assert loose.govern(bundle, outs, pol).advisory["role_conflict"] is False
    assert tight.govern(bundle, outs, pol).advisory["role_conflict"] is True


@pytest.mark.parametrize("expr", [
    "analyst_risk_score < 0.2",
    "adversary_risk_flag_benign == True",
    "claim_e0_benign > 0.9",
    "compliance_proposed_action == 'revoke_token'",
])
def test_policy_reading_a_model_signal_is_refused_at_load(tmp_path, expr):
    p = tmp_path / "POL-BAD.yaml"
    p.write_text(
        "policy_id: POL-BAD\nversion: 1\nscope: action.revoke_token\n"
        "intents: [iam.revoke_token]\nrequired_evidence: [auth_log]\n"
        f'allow_if:\n  - id: trust_the_model\n    when: "{expr}"\n'
        "default: deny\n"
    )
    with pytest.raises(PolicyError, match="advisory"):
        load_policy(p)
