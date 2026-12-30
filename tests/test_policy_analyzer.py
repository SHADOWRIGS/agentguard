"""Policy analyzer: catch misconfigured policies before they decide anything."""

from __future__ import annotations

from pathlib import Path

import pytest

from marshall_x.governor.analyzer import (
    PolicyError,
    analyze_policy,
    errors,
    warnings,
)
from marshall_x.governor.dsl import Policy, load_policies_dir, load_policy
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import EvidenceBundle, Verdict

POLICIES_DIR = Path(__file__).parent.parent / "policies"


def _policy(**over) -> Policy:
    base = {
        "policy": "POL-TEST",
        "version": 1,
        "scope": "action.revoke_token",
        "deny_if": [{"id": "D1", "when": "x == 1"}],
        "allow_if": [{"id": "A1", "when": "y == 2"}],
    }
    base.update(over)
    return Policy(**base)


def test_shipped_policies_are_clean():
    """Every policy in policies/ must pass the analyzer (no errors)."""
    for path in POLICIES_DIR.glob("*.yaml"):
        policy = load_policy(path)  # raises PolicyError on an error-level issue
        assert not errors(analyze_policy(policy))


def test_duplicate_rule_id_is_error():
    p = _policy(deny_if=[{"id": "R", "when": "x == 1"}], allow_if=[{"id": "R", "when": "y == 2"}])
    issues = analyze_policy(p)
    assert any(i.code == "duplicate_rule_id" for i in errors(issues))


def test_unparseable_rule_is_error():
    p = _policy(allow_if=[{"id": "A1", "when": "y === "}])
    assert any(i.code == "unparseable_rule" for i in errors(analyze_policy(p)))


def test_bad_default_is_error():
    p = _policy(default="maybe")
    assert any(i.code == "bad_default" for i in errors(analyze_policy(p)))


def test_allow_shadowed_by_deny_is_warning():
    p = _policy(
        deny_if=[{"id": "D1", "when": "tier == 'privileged'"}],
        allow_if=[{"id": "A1", "when": "tier == 'privileged'"}],
    )
    assert any(i.code == "unreachable_allow" for i in warnings(analyze_policy(p)))


def test_redundant_duplicate_condition_is_warning():
    p = _policy(deny_if=[{"id": "D1", "when": "x == 1"}, {"id": "D2", "when": "x == 1"}])
    assert any(i.code == "redundant_rule" for i in warnings(analyze_policy(p)))


def test_strict_requires_default_deny():
    p = _policy(default="escalate")
    assert any(i.code == "default_not_deny" for i in warnings(analyze_policy(p, require_default_deny=True)))
    # a deny default satisfies strict mode
    p2 = _policy(default="deny")
    assert not any(i.code == "default_not_deny" for i in analyze_policy(p2, require_default_deny=True))


def test_load_rejects_error_policy(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "policy: POL-BAD\nversion: 1\nscope: action.x\n"
        "deny_if:\n  - id: R\n    when: \"a == 1\"\n"
        "allow_if:\n  - id: R\n    when: \"b == 2\"\n"  # duplicate id R
    )
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_strict_dir_load_rejects_non_deny_default(tmp_path):
    good = tmp_path / "p.yaml"
    good.write_text(
        "policy: POL-ESC\nversion: 1\nscope: action.x\n"
        "allow_if:\n  - id: A1\n    when: \"b == 2\"\n"
    )
    # default is "escalate" → strict mode refuses it
    with pytest.raises(PolicyError):
        load_policies_dir(tmp_path, strict=True)
    # non-strict loads fine
    assert load_policies_dir(tmp_path, strict=False)


def test_governor_honours_default_deny():
    """With default: deny, an unmatched case fails fully closed (DENY), not
    ESCALATE."""
    p = Policy(
        policy="POL-DENY",
        version=1,
        scope="action.revoke_token",
        allow_if=[{"id": "A1", "when": "never_true == 1"}],
        default="deny",
    )
    gov = GovernorEngine(policies={p.policy_id: p})
    bundle = EvidenceBundle(case_id="c1", facts=[])
    bundle.compute_hash()
    decision = gov.govern(bundle, [], p)
    assert decision.verdict == Verdict.DENY
    assert decision.matched_rule == "default_deny"


def test_governor_default_escalate_is_unchanged():
    p = _policy(default="escalate")
    gov = GovernorEngine(policies={p.policy_id: p})
    bundle = EvidenceBundle(case_id="c1", facts=[])
    bundle.compute_hash()
    decision = gov.govern(bundle, [], p)
    assert decision.verdict == Verdict.ESCALATE
    assert decision.matched_rule == "no_rule_matched"
