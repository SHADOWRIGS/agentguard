"""Audit H9 / row 35 + F-10 / row 38:
- replay must judge a past case against the policy as it stood at DECISION time,
  not a later-edited live policy (policy snapshot in the vault);
- replay must compare the WHOLE decision (verdict, rule, allowed tools, plan),
  not just verdict + matched rule.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from marshall_x import config
from marshall_x.gateway import deps
from marshall_x.gateway.app import _process_case, _replay
from marshall_x.governor.dsl import Policy

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(autouse=True)
def _reset_singletons():
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)
    yield
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)


def _suspicious() -> dict:
    with (FIXTURES / "suspicious_token_input.json").open() as f:
        return json.load(f)


def test_policy_snapshot_is_stable_and_content_addressed():
    p = Policy(policy="POL-X", version=1, allow_if=[])
    h1 = p.sha256()
    # same content -> same hash
    assert Policy.model_validate(p.snapshot()).sha256() == h1
    # changed content -> different hash
    p2 = p.model_copy(update={"version": 2})
    assert p2.sha256() != h1


async def test_replay_uses_decision_time_policy_not_live_edit():
    resp = await _process_case("iam.revoke_token", _suspicious(), tenant_id="t1")
    case_id = resp.case_id

    # Now corrupt the LIVE policy registry: delete every policy. A naive replay
    # that reads the live registry would fall over / change the verdict.
    gov = deps.get_governor()
    gov.policies.clear()

    result = _replay(case_id)
    assert result["policy_source"] == "snapshot"
    # The replayed verdict/rule still match what was stored at decision time.
    assert result["replayed_verdict"] == result["original_verdict"]
    assert result["replayed_rule"] == result["original_rule"]
    assert result["deterministic"] is True


async def test_replay_reports_full_decision_fields():
    resp = await _process_case("iam.revoke_token", _suspicious(), tenant_id="t1")
    result = _replay(resp.case_id)
    # F-10: the comparison exposes every component, not just the verdict.
    for key in ("verdict_match", "rule_match", "tools_match", "plan_match"):
        assert key in result
    assert result["deterministic"] == all(
        result[k] for k in ("verdict_match", "rule_match", "tools_match", "plan_match")
    )
