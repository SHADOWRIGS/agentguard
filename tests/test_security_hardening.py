"""Security-hardening tests ported from the build/marshall_x line.

Covers the net-new gaps the audit found that main did not yet cover:
  * the executor must reject an UNSIGNED decision (empty signature), not just a
    forged one — an unsigned ALLOW must never execute (fail-closed);
  * the tool name is canonicalized (strip + lower) once and used for every
    allowlist / adapter lookup, so a check-vs-execute mismatch can't route a
    smuggled name past the allowlist;
  * a scalar fact wrapped as {"raw": False} must read as False in a rule, not
    as a truthy dict (a silent policy bypass);
  * ``strictest`` always keeps the most restrictive verdict.
"""

from __future__ import annotations

from marshall_x.executor.engine import ExecutionEngine
from marshall_x.governor.engine import _build_context, strictest
from marshall_x.governor.sign import sign_decision
from marshall_x.models import (
    ActionPlan,
    ActionStep,
    Decision,
    EvidenceBundle,
    ExecutionStatus,
    Fact,
    Verdict,
)


def _allow_decision(tool: str = "revoke_token") -> Decision:
    return Decision(
        case_id="c-1",
        policy_id="POL-IAM-007",
        policy_version=1,
        verdict=Verdict.ALLOW,
        matched_rule="test",
        allowed_tools=[tool],
        action_plan=ActionPlan(steps=[ActionStep(tool=tool)]),
    )


# --- #2: executor fail-closed on signatures ---

async def test_unsigned_allow_decision_is_rejected():
    ex = ExecutionEngine(dry_run=True)
    d = _allow_decision()
    assert d.signature == ""  # never signed
    res = await ex.run(d)
    assert res.status == ExecutionStatus.FAILED
    assert [s.tool for s in res.steps] == ["__signature_check__"]
    assert res.steps[0].output["error"] == "signature_missing"


async def test_signed_allow_decision_executes_dry_run():
    ex = ExecutionEngine(dry_run=True)
    d = _allow_decision()
    sign_decision(d, ex.signing_key)
    res = await ex.run(d)
    assert res.status == ExecutionStatus.DRY_RUN
    assert any(s.tool == "revoke_token" and s.status == ExecutionStatus.DRY_RUN for s in res.steps)


async def test_tampered_signature_is_rejected():
    ex = ExecutionEngine(dry_run=True)
    d = _allow_decision()
    sign_decision(d, ex.signing_key)
    d.signature = d.signature[:-1] + ("0" if d.signature[-1] != "0" else "1")
    res = await ex.run(d)
    assert res.status == ExecutionStatus.FAILED
    assert res.steps[0].output["error"] == "signature_mismatch"


# --- action-name canonicalization ---

async def test_tool_name_is_canonicalized_against_allowlist():
    # Trailing space + mixed case must route to the same allowlisted tool, with
    # the allowlist check and the adapter lookup agreeing (no mismatch).
    ex = ExecutionEngine(dry_run=True)
    d = _allow_decision(tool="  REVOKE_TOKEN  ")
    sign_decision(d, ex.signing_key)  # signs the raw (spaced) payload
    res = await ex.run(d)
    assert res.status == ExecutionStatus.DRY_RUN
    assert any(s.tool == "revoke_token" and s.status == ExecutionStatus.DRY_RUN for s in res.steps)


async def test_unknown_tool_is_rejected():
    ex = ExecutionEngine(dry_run=True)
    d = _allow_decision(tool="wipe_everything")
    sign_decision(d, ex.signing_key)
    res = await ex.run(d)
    assert res.status == ExecutionStatus.FAILED
    assert res.steps[0].output["error"] == "tool_not_in_allowlist"


# --- scalar-fact unwrap ---

def test_scalar_false_fact_is_not_truthy_in_context():
    bundle = EvidenceBundle(
        case_id="c",
        facts=[
            Fact(type="mfa_satisfied", value={"raw": False}, provenance="test"),
            Fact(type="amount_eur", value={"raw": 0}, provenance="test"),
        ],
    )
    ctx = _build_context(bundle, [])
    assert ctx["mfa_satisfied"] is False
    assert ctx["amount_eur"] == 0


def test_dict_fact_is_still_flattened():
    bundle = EvidenceBundle(
        case_id="c",
        facts=[Fact(type="geoip", value={"country": "RU", "distance_km": 5000}, provenance="test")],
    )
    ctx = _build_context(bundle, [])
    assert ctx["geoip_country"] == "RU"
    assert ctx["geoip_distance_km"] == 5000
    assert ctx["geoip"] == {"country": "RU", "distance_km": 5000}


# --- strictest() ---

def _d(verdict: Verdict) -> Decision:
    return Decision(case_id="c", policy_id="p", policy_version=1, verdict=verdict, matched_rule="m")


def test_strictest_keeps_most_restrictive():
    assert strictest(_d(Verdict.ALLOW), _d(Verdict.DENY)).verdict == Verdict.DENY
    assert strictest(_d(Verdict.ALLOW), _d(Verdict.ESCALATE)).verdict == Verdict.ESCALATE
    assert strictest(_d(Verdict.ESCALATE), _d(Verdict.REQUIRE_MORE_EVIDENCE)).verdict == (
        Verdict.REQUIRE_MORE_EVIDENCE
    )
    assert strictest(_d(Verdict.ALLOW)).verdict == Verdict.ALLOW
