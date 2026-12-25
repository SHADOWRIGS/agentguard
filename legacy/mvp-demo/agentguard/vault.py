"""Audit Vault: append-only, hash-chained JSONL log.

Each record stores the SHA-256 of the previous record, so editing, deleting
or reordering any past record breaks verification from that point on.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import canonical_json, sha256_of

GENESIS = "0" * 64


class Vault:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def records(self) -> list[dict[str, Any]]:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def _last_hash(self) -> str:
        recs = self.records()
        return recs[-1]["hash"] if recs else GENESIS

    def append(self, body: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
        recs = self.records()
        record = {
            "seq": len(recs) + 1,
            "ts": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
            "prev_hash": recs[-1]["hash"] if recs else GENESIS,
            "body": body,
        }
        record["hash"] = sha256_of(record)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(canonical_json(record) + "\n")
        return record

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        recs = self.records()
        for i, rec in enumerate(recs, start=1):
            if rec.get("seq") != i:
                return False, f"record {i}: sequence number is {rec.get('seq')}, expected {i}"
            if rec.get("prev_hash") != prev:
                return False, f"record {i}: prev_hash does not match previous record"
            unhashed = {k: v for k, v in rec.items() if k != "hash"}
            if sha256_of(unhashed) != rec.get("hash"):
                return False, f"record {i}: content was modified (hash mismatch)"
            prev = rec["hash"]
        return True, f"chain intact: {len(recs)} record(s)"

    def evidence_pack(self, seq: int) -> dict[str, Any]:
        """Everything an auditor needs for one decision, plus the chain head."""
        recs = self.records()
        if not 1 <= seq <= len(recs):
            raise IndexError(f"no record with seq {seq}")
        ok, msg = self.verify()
        rec = recs[seq - 1]
        body = rec["body"]
        return {
            "evidence_pack_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "record": rec,
            "summary": {
                "event": body["event"]["kind"],
                "subject": body["event"]["subject"],
                "proposed_action": body["debate"]["proposal"]["action"],
                "proposed_by": body["debate"]["proposal"]["agent"],
                "verdict": body["decision"]["verdict"],
                "rules_fired": body["decision"]["rules_fired"],
                "executed": body["execution"]["executed"],
                "policy_id": body["decision"]["policy_id"],
                "policy_hash": body["decision"]["policy_hash"],
            },
            "chain": {
                "verified": ok,
                "message": msg,
                "head_seq": len(recs),
                "head_hash": recs[-1]["hash"],
            },
            "how_to_verify": (
                "Recompute SHA-256 over the canonical JSON (sorted keys, no spaces) of the record without "
                "its 'hash' field; it must equal 'hash'. Then check 'prev_hash' links back to the previous "
                "record, up to the chain head, with `python -m agentguard verify`."
            ),
            "disclaimer": (
                "Evidence of how a decision was made and which rules applied. "
                "Not a certificate of EU AI Act conformity."
            ),
        }
