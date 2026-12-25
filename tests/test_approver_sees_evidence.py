"""Audit row 39: the human approver must see the evidence and the debate the
escalation rests on — not just a case id — so approval is informed."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from marshalix import config
from marshalix.gateway import approvals, deps

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _reset():
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)


def test_pending_item_carries_evidence_and_debate(monkeypatch):
    # Force live mode so a self-asserted ALLOW escalates and lands in the queue.
    monkeypatch.setenv("MARSHALIX_DRY_RUN", "false")
    monkeypatch.setenv("MARSHALIX_SIGNING_KEY", "a-real-key")
    monkeypatch.setenv("MARSHALIX_API_KEYS", "k1")
    _reset()
    try:
        from marshalix.gateway.app import _process_case

        with (FIXTURES / "suspicious_token_input.json").open() as f:
            suspicious = json.load(f)
        asyncio.run(_process_case("iam.revoke_token", suspicious, "t"))
        pending = approvals.list_pending(
            deps.get_vault(),
            86400,
            deps.get_executor().signing_key,
        )
        assert pending, "expected at least one pending escalation"
        item = pending[0]
        assert "evidence" in item and isinstance(item["evidence"], list)
        assert item["evidence"], "evidence list should not be empty"
        assert item.get("evidence_bundle_hash")
        assert "recommendations" in item and isinstance(item["recommendations"], list)
    finally:
        _reset()
