"""Check Marshall X decisions offline, with nothing but the public key.

For an external auditor. This one file needs only Python and ``cryptography``,
not Marshall X, so it repeats the canonical formats on purpose; tests keep them
equal to ``governor/sign.py``, ``governor/dsl.py`` and ``models.py``.

    python verify_offline.py --public-key KEY_HEX --export case.json
    python verify_offline.py --public-key KEY_HEX --vault vault.db [--expect-head HASH]

Get the public key from the bank through a separate channel. A key printed inside
the file being checked proves nothing, so it is never used to verify.

What a pass means: every decision was signed by the holder of the private key and
has not changed since, and the evidence and the policy text are the ones that were
signed. Other records (votes of models, human approvals, execution results) are covered only by
the hash chain. Someone who can rewrite the whole file can rebuild that chain, so
compare its head with one you noted earlier (``--expect-head``).

Exit code: 0 everything verified, 1 something did not verify, 2 input unreadable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SIGNED_FIELDS = (
    "decision_id", "policy_id", "policy_version", "verdict", "matched_rule",
    "allowed_tools", "action_plan", "evidence_bundle_hash", "policy_sha256",
)


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def _sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical(obj)).hexdigest()


def parse_public_key(text: str) -> Ed25519PublicKey:
    raw = bytes.fromhex(text.strip())
    if len(raw) != 32:
        raise ValueError("the public key must be 32 bytes of hex")
    return Ed25519PublicKey.from_public_bytes(raw)


def check_decision(case_id: str, decision: dict[str, Any], key: Ed25519PublicKey) -> str:
    """Return "" when the signature is good, otherwise the reason it is not."""
    if not decision.get("signature"):
        return "decision is not signed"
    algo = decision.get("sig_algo") or "hmac"
    if algo != "ed25519":
        return f"signed with {algo}: only the holder of the secret can check it"
    missing = [f for f in _SIGNED_FIELDS if f not in decision]
    if missing:
        return "signed fields are missing: " + ", ".join(missing)
    payload = {f: decision[f] for f in _SIGNED_FIELDS}
    payload |= {"case_id": case_id, "expires_at": decision.get("expires_at") or ""}
    try:
        key.verify(bytes.fromhex(decision["signature"]), _canonical(payload))
    except (InvalidSignature, ValueError, TypeError):
        return "signature does not match: the decision was changed or signed with another key"
    return ""


def check_evidence(case_id: str, decision: dict[str, Any], evidence: dict[str, Any] | None) -> tuple[str, str]:
    """Return (error, note) for the link between a signed decision and its evidence."""
    signed = decision.get("evidence_bundle_hash")
    if not signed:
        return "", "decision does not name its evidence, so the evidence is not proven"
    if not evidence:
        return "signed evidence is missing", ""
    if _sha256({"case_id": case_id, "facts": evidence.get("facts")}) != signed:
        return "evidence differs from what was signed", ""
    return "", ""


def check_policy(decision: dict[str, Any], seen: set[str]) -> tuple[str, str]:
    """Return (error, note) for the link between a signed decision and the policy text.

    ``seen`` holds hashes of policy texts met so far: a decision made after a human
    approval names its policy but does not repeat the text.
    """
    signed = decision.get("policy_sha256")
    snapshot = decision.get("policy_snapshot")
    if snapshot is not None:
        if _sha256(snapshot) != signed:
            return "policy text differs from what was signed", ""
        seen.add(signed)
        return "", ""
    if not signed:
        return "", "decision was made without a policy"
    return "", "" if signed in seen else "the signed policy text is not in this file"


class Record(NamedTuple):
    entry_id: str
    event_type: str
    case_id: str
    payload: dict[str, Any]
    timestamp: str
    prev_hash: str
    entry_hash: str


def _payload(raw: str) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("a vault record is not a JSON object")  # noqa: TRY004 (bad input, not a bug)
    return value


class Report:
    def __init__(self) -> None:
        self.decisions = 0
        self.records = 0
        self.head = ""
        self.errors: list[str] = []
        self.notes: list[str] = []
        self._policies: set[str] = set()

    @property
    def ok(self) -> bool:
        return self.decisions > 0 and not self.errors

    def add(self, case_id: str, decision: dict[str, Any], evidence: dict[str, Any] | None, key: Ed25519PublicKey) -> None:
        self.decisions += 1
        where = f"case {case_id}, decision {decision.get('decision_id', '?')}"
        if error := check_decision(case_id, decision, key):
            self.errors.append(f"{where}: {error}")
            return
        for error, note in (check_evidence(case_id, decision, evidence), check_policy(decision, self._policies)):
            if error:
                self.errors.append(f"{where}: {error}")
            if note:
                self.notes.append(f"{where}: {note}")


def _check_records(records: Iterable[Record], key: Ed25519PublicKey, *, linked: bool) -> Report:
    """``linked`` is for a whole vault, where each record must name the one before it."""
    report = Report()
    evidence: dict[str, dict[str, Any]] = {}
    prev = ""
    for r in records:
        report.records += 1
        body = {"entry_id": r.entry_id, "event_type": r.event_type, "case_id": r.case_id,
                "payload": r.payload, "timestamp": r.timestamp, "prev_hash": r.prev_hash}
        if linked and r.prev_hash != prev:
            report.errors.append(f"record {r.entry_id}: chain is broken, a record before it was removed or replaced")
        if _sha256(body) != r.entry_hash:
            report.errors.append(f"record {r.entry_id}: content was changed")
        prev = r.entry_hash
        if r.event_type == "evidence_fixed":
            evidence.setdefault(r.case_id, r.payload)
        elif r.event_type == "decision":
            report.add(r.case_id, r.payload, evidence.get(r.case_id), key)
    report.head = prev if linked else ""
    return report


def verify_export(package: Any, key: Ed25519PublicKey) -> Report:
    try:
        # JSON writes UTC as "Z"; the hash was taken over "+00:00".
        records = [
            Record(e["entry_id"], e["event_type"], e["case_id"], e["payload"],
                   e["timestamp"].replace("Z", "+00:00"), e["prev_hash"], e["entry_hash"])
            for e in package["events"]
        ]
        if not all(isinstance(r.payload, dict) for r in records):
            raise TypeError
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("this is not a Marshall X case export") from exc
    report = _check_records(records, key, linked=False)
    report.notes.append("one case only: use --vault to check that no records are missing")
    return report


def verify_vault(path: Path, key: Ed25519PublicKey, expect_head: str = "") -> Report:
    # Read-only: checking a vault must not be able to change it.
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT entry_id, event_type, case_id, payload, timestamp, prev_hash, entry_hash FROM vault ORDER BY seq"
        )
        report = _check_records(
            (Record(i, ev, case, _payload(raw), ts, ph, h) for i, ev, case, raw, ts, ph, h in rows), key, linked=True)
    finally:
        conn.close()
    if expect_head and expect_head != report.head:
        report.errors.append("last hash differs from the one you expected: records were added, removed or rebuilt")
    elif not expect_head:
        report.notes.append("without --expect-head, records cut from the end cannot be noticed")
    return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check Marshall X decisions offline with a public key.")
    p.add_argument("--public-key", required=True, help="Ed25519 public key, 64 hex characters")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--export", type=Path, help="JSON from /api/cases/<id>/export")
    source.add_argument("--vault", type=Path, help="copy of the vault SQLite file")
    p.add_argument("--expect-head", default="", help="last hash you noted at an earlier check")
    args = p.parse_args(argv)
    if args.expect_head and args.export:
        p.error("--expect-head works only with --vault")
    try:
        key = parse_public_key(args.public_key)
        if args.vault:
            report = verify_vault(args.vault, key, args.expect_head)
        else:
            report = verify_export(json.loads(args.export.read_text(encoding="utf-8")), key)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"cannot check: {exc}", file=sys.stderr)
        return 2
    if not report.decisions:
        report.errors.append("no decisions found, so nothing was verified")
    print(json.dumps({
        "verified": report.ok, "decisions": report.decisions, "records": report.records,
        "chain_head": report.head, "errors": report.errors, "notes": report.notes,
    }, indent=2, ensure_ascii=False))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
