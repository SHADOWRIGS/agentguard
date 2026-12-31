"""Audit F3 (2026-12-31): replay must reproduce a case against the RUNTIME MODE
that was in effect at DECISION time, not the stand's current mode.

A case decided in dry-run (where an ALLOW built from untrusted case-input
evidence stays ALLOW) must replay as that same ALLOW even after the stand is
switched to live (dry_run=False) — otherwise flipping the stand's mode would
silently rewrite the verdict of a historical case, breaking reproducibility.
The replay result must also surface runtime_mode_mismatch so the mode change is
visible, not hidden.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from marshall_x import config
from marshall_x.gateway import deps
from marshall_x.gateway.app import _process_case, _replay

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


async def test_replay_reproduces_decision_time_mode_after_stand_flips_to_live():
    # Decided in dry-run (the default): a would-be ALLOW on untrusted
    # case-input evidence is NOT downgraded, so the stored verdict is ALLOW.
    resp = await _process_case("iam.revoke_token", _suspicious(), tenant_id="t1")
    assert resp.verdict == "ALLOW"
    assert resp.dry_run is True

    # The stand is later switched to LIVE. A naive replay that reads the
    # current mode would now downgrade this old ALLOW to ESCALATE
    # (untrusted_evidence) — a different verdict for the same frozen case.
    deps.get_executor().dry_run = False

    result = _replay(resp.case_id)

    # Replay used the mode frozen at decision time (dry-run), so the verdict is
    # reproduced exactly, and the mode change is flagged rather than hidden.
    assert result["replay_dry_run"] is True
    assert result["runtime_mode_mismatch"] is True
    assert result["replayed_verdict"] == result["original_verdict"] == "ALLOW"
    assert result["deterministic"] is True


async def test_replay_no_mismatch_when_mode_unchanged():
    resp = await _process_case("iam.revoke_token", _suspicious(), tenant_id="t1")
    # No mode change on the stand.
    result = _replay(resp.case_id)
    assert result["runtime_mode_mismatch"] is False
    assert result["replay_dry_run"] is True
    assert result["deterministic"] is True
