"""Intervention modes never loosen a verdict and survive replay."""

import pytest
from fastapi.testclient import TestClient

from marshall_x.governor.dsl import Policy
from marshall_x.governor.modes import apply_mode
from marshall_x.models import ActionPlan, Decision, Verdict

BASE = {"policy": "P", "version": 1, "scope": "action.x"}


def _decision(verdict):
    return Decision(case_id="c", policy_id="P", policy_version=1, verdict=verdict,
                    matched_rule="A1", allowed_tools=["x"], action_plan=ActionPlan())


@pytest.mark.parametrize("mode", ["enforce", "confirm", "guide", "monitor"])
@pytest.mark.parametrize("verdict", [Verdict.DENY, Verdict.ESCALATE])
@pytest.mark.parametrize("dry_run", [True, False])
def test_no_mode_turns_a_stop_into_an_allow(mode, verdict, dry_run):
    d = _decision(verdict)
    apply_mode(d, Policy(**BASE, mode=mode, guide_to="ask the SOC lead"), dry_run=dry_run)
    assert d.verdict == verdict


def test_confirm_sends_allow_to_a_person():
    d = _decision(Verdict.ALLOW)
    info = apply_mode(d, Policy(**BASE, mode="confirm"), dry_run=True)
    assert d.verdict == Verdict.ESCALATE and d.allowed_tools == []
    assert d.matched_rule == "mode_confirm:A1" and info["mode"] == "confirm"


def test_guide_attaches_the_approved_way_only_when_stopped():
    p = Policy(**BASE, mode="guide", guide_to="use the approved export connector")
    assert apply_mode(_decision(Verdict.DENY), p, dry_run=True)["guidance"] == p.guide_to
    assert "guidance" not in apply_mode(_decision(Verdict.ALLOW), p, dry_run=True)


def test_monitor_is_enforce_when_actions_really_run():
    assert apply_mode(_decision(Verdict.DENY), Policy(**BASE, mode="monitor"), dry_run=False)["mode"] == "enforce"
    assert apply_mode(_decision(Verdict.DENY), Policy(**BASE, mode="monitor"), dry_run=True)["mode"] == "monitor"


def test_unknown_mode_refuses_to_load():
    with pytest.raises(ValueError):
        Policy(**BASE, mode="off")


def test_default_mode_keeps_the_old_policy_hash():
    snap = Policy(**BASE).snapshot()
    assert "mode" not in snap and "guide_to" not in snap
    assert "mode" in Policy(**BASE, mode="confirm").snapshot()


def test_confirm_through_the_gateway_and_replay():
    from marshall_x.gateway import deps
    from marshall_x.gateway.app import app

    deps.reset_all()
    try:
        client = TestClient(app)
        policy = deps.get_governor().find_policy("revoke_token")
        policy.mode = "confirm"
        case = {"intent": "revoke_token", "input": {
            "user_id": "u1", "auth_log": {"failed_attempts": 7},
            "geoip": {"countries_10min": 4, "distance_km": 9000},
            "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}}
        out = client.post("/api/cases", json=case).json()
        # This case is allowed by rule A1 in enforce mode; confirm must hold it for a person.
        assert out["verdict"] == "ESCALATE" and out["matched_rule"] == "mode_confirm:A1"
        stored = [e for e in deps.get_vault().get_by_case(out["case_id"]) if e.event_type.value == "decision"][-1]
        assert stored.payload["mode"] == "confirm"
        assert client.post(f"/api/cases/{out['case_id']}/replay").json()["deterministic"] is True
    finally:
        deps.reset_all()
