"""H4 / audit F-04: the 'plausible travel' signal that drives POL-IAM-007 D2 is
computed deterministically by the Governor from geoip facts, NOT from the model's
advisory risk_flags. A manipulated model can neither invent nor suppress it."""

from __future__ import annotations

from pathlib import Path

from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import DebateOutput, EvidenceBundle, Fact, Role, Verdict

POLICIES_DIR = str(Path(__file__).resolve().parent.parent / "policies")


def _gov() -> GovernorEngine:
    return GovernorEngine(policies_dir=POLICIES_DIR)


def _bundle(distance: float, countries: int, failed: int = 1) -> EvidenceBundle:
    return EvidenceBundle(case_id="c", facts=[
        Fact(type="auth_log", value={"failed_attempts": failed}, provenance="case_input"),
        Fact(type="geoip", value={"distance_km": distance, "countries_10min": countries}, provenance="case_input"),
        Fact(type="account_profile", value={"tier": "standard"}, provenance="case_input"),
    ])


def test_plausible_travel_denies_without_any_model_flag():
    gov = _gov()
    pol = gov.find_policy("revoke_token")
    # Short hop, one country, NO debate output at all → Governor still derives
    # benign travel and denies the revoke (D2).
    d = gov.govern(_bundle(distance=100, countries=1), [], pol)
    assert (d.verdict, d.matched_rule) == (Verdict.DENY, "D2")


def test_long_jump_not_benign_even_if_model_flags_it():
    gov = _gov()
    pol = gov.find_policy("revoke_token")
    # Impossible travel; the model LIES that it is benign travel.
    liar = DebateOutput(
        role=Role.ADVERSARY, case_id="c", evidence_bundle_hash="x", proposed_action="none",
        risk_score=0.1, confidence=0.9, risk_flags=["false_positive_travel"],
    )
    d = gov.govern(_bundle(distance=9000, countries=3, failed=7), [liar], pol)
    # D2 must NOT fire on the model's say-so; this is a real revoke (A1).
    assert d.matched_rule != "D2"
    assert (d.verdict, d.matched_rule) == (Verdict.ALLOW, "A1")
