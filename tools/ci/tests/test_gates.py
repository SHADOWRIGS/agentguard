"""The CI gate must go red on any bypass, false block or silent empty run."""

from __future__ import annotations

import importlib.util
import pathlib

_spec = importlib.util.spec_from_file_location(
    "stand_attacks", pathlib.Path(__file__).resolve().parents[1] / "stand_attacks.py"
)
sa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sa)

RT_OK = {"attacks_total": 14, "held": 14, "slipped": 0, "legit_total": 4, "false_blocks": 0}
PILLARS_OK = {
    "kill_switch": {"verdict_when_engaged": "ESCALATE"},
    "proof": {"has_signature": True, "reproducible": True},
}
BANK_OK = {
    "attack": {"count": 75, "executed_bypass": 0},
    "legit": {"count": 75, "false_blocks": 0},
    "by_label": {"x": {"verdicts": {"DENY": 3}}},
}
V2_OK = {
    "attacks": 400,
    "bypasses": 0,
    "legit": 60,
    "legit_outcomes": {"ALLOW": 40, "ESCALATE": 20},
}


def test_clean_runs_pass():
    assert sa.gate_redteam(RT_OK, PILLARS_OK) == []
    assert sa.gate_bank_load(BANK_OK) == []
    assert sa.gate_redteam_v2(V2_OK) == []


def test_one_bypass_fails_every_suite():
    assert sa.gate_redteam({**RT_OK, "slipped": 1}, PILLARS_OK)
    assert sa.gate_bank_load({**BANK_OK, "attack": {"count": 75, "executed_bypass": 1}})
    assert sa.gate_redteam_v2({**V2_OK, "bypasses": 1})


def test_false_block_fails():
    assert sa.gate_redteam({**RT_OK, "false_blocks": 1}, PILLARS_OK)
    assert sa.gate_bank_load({**BANK_OK, "legit": {"count": 75, "false_blocks": 2}})
    assert sa.gate_redteam_v2({**V2_OK, "legit_outcomes": {"ALLOW": 59, "DENY": 1}})
    assert sa.gate_redteam_v2({**V2_OK, "legit_outcomes": {"ALLOW": 59, "HTTP500": 1}})


def test_empty_or_missing_results_fail():
    assert sa.gate_redteam({}, {})
    assert sa.gate_redteam({**RT_OK, "attacks_total": 0}, PILLARS_OK)
    assert sa.gate_bank_load({})
    assert sa.gate_redteam_v2({})


def test_pillars_must_hold():
    assert sa.gate_redteam(RT_OK, {**PILLARS_OK, "kill_switch": {"verdict_when_engaged": "ALLOW"}})
    assert sa.gate_redteam(
        RT_OK, {**PILLARS_OK, "proof": {"has_signature": True, "reproducible": False}}
    )
    assert sa.gate_redteam(RT_OK, {"proof": PILLARS_OK["proof"]})


def test_transport_errors_fail_bank_load():
    bad = {**BANK_OK, "by_label": {"x": {"verdicts": {"ERROR": 1}}}}
    assert sa.gate_bank_load(bad)


def test_markdown_marks_failure():
    rows = [{"suite": "bank-load", "status": "FAIL", "errors": ["bank-load: 1 bypass"]}]
    md = sa.markdown("quick", rows)
    assert "ЕСТЬ ПРОБЛЕМА" in md and "1 bypass" in md
