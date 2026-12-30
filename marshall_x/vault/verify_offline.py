"""Check Marshall X decisions offline, with nothing but the public key.

For an external auditor. This one file needs only Python and ``cryptography``,
not Marshall X, so it repeats the canonical formats on purpose; tests keep them
equal to ``governor/sign.py``, ``governor/dsl.py`` and ``models.py``.

    python verify_offline.py --public-key KEY_HEX --export case.json
    python verify_offline.py --public-key KEY_HEX --vault vault.db [--expect-head HASH]

Add ``--reviewer-key ID=KEY_HEX`` for each reviewer to check human approvals and the
kill switch too. Then an approval that cannot be checked is an error.

Get the public keys from the bank through a separate channel. A key printed inside
the file being checked proves nothing, so it is never used to verify.

What a pass means: every decision was signed by the holder of the private key and
has not changed since, and the evidence and the policy text are the ones that were
signed. Human approvals are proven only with ``--reviewer-key``. Other records (votes
of models, execution results) are covered only by the hash chain. Someone who can rewrite the whole file can rebuild that chain, so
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


# Written next to the signed body, so not part of it.
_OVERRIDE_META = ("reviewer_signature", "reviewer_sig_algo", "reviewer_public_key")
_KILL_SWITCH_META = ("signature", "sig_algo", "public_key")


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


def _check_client_signed(record: dict[str, Any], who: str, keys: dict[str, Ed25519PublicKey]) -> str:
    """A reviewer signed on their own device (SEC-05): the signature is over the
    statement, and the statement must say what the record says."""
    stmt = record.get("client_statement")
    if not isinstance(stmt, dict):
        return "client signature without the statement it signs"
    if who not in keys:
        return "no trusted key was given for this person"
    if record.get("client_sig_algo") == "webauthn":
        from marshall_x.gateway import webauthn
        trusted = keys[who]
        if not isinstance(trusted, str) or trusted != record.get("client_public_key"):
            return "the WebAuthn key in the record is not the trusted key for this person"
        expected = {"case_id": record.get("case_id"), "decision_id": record.get("decision_id"),
                    "evidence_bundle_hash": record.get("bundle_hash"),
                    "approved": record.get("approved"), "reviewer": who}
        if any(stmt.get(k) != v for k, v in expected.items()):
            return "the signed statement says something other than the record"
        ok, why = webauthn.verify_assertion_offline(stmt, str(record.get("client_signature", "")), trusted)
        return "" if ok else f"WebAuthn approval does not verify: {why}"
    if not isinstance(keys[who], Ed25519PublicKey):
        return "the trusted key for this person is not an Ed25519 key"
    expected = {"case_id": record.get("case_id"), "decision_id": record.get("decision_id"),
                "evidence_bundle_hash": record.get("bundle_hash"),
                "approved": record.get("approved"), "reviewer": who}
    if any(stmt.get(k) != v for k, v in expected.items()):
        return "the signed statement says something other than the record"
    try:
        keys[who].verify(bytes.fromhex(str(record["client_signature"])), _canonical(stmt))
    except (InvalidSignature, ValueError, TypeError):
        return "client signature does not match: the record was changed or signed with another key"
    return ""


def check_person(record: dict[str, Any], who: str, meta: tuple[str, str, str], keys: dict[str, Ed25519PublicKey]) -> str:
    """Return "" when ``who`` signed the record, otherwise the reason this is not proven."""
    if record.get("client_signature"):
        return _check_client_signed(record, who, keys)
    signature, algo, _ = (record.get(name) for name in meta)
    if algo != "ed25519":
        return "signed with the shared server secret, so it does not prove who made it"
    if who not in keys or not isinstance(keys[who], Ed25519PublicKey):
        return "no trusted key was given for this person"
    try:
        keys[who].verify(bytes.fromhex(signature), _canonical({k: v for k, v in record.items() if k not in meta}))
    except (InvalidSignature, ValueError, TypeError):
        return "signature does not match: the record was changed or signed with another key"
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
    def __init__(self, reviewer_keys: dict[str, Ed25519PublicKey] | None = None) -> None:
        self.reviewer_keys = reviewer_keys or {}
        self.decisions = 0
        self.approvals_verified = 0
        self.approvals_not_verified = 0
        self.records = 0
        self.head = ""
        self.errors: list[str] = []
        self.notes: list[str] = []
        self._policies: set[str] = set()
        self._first_approvers: dict[str, set[str]] = {}
        self._approvals: dict[str, dict[str, Any]] = {}  # case -> proven final approval, not used yet

    @property
    def ok(self) -> bool:
        return self.decisions > 0 and not self.errors

    def add(self, case_id: str, decision: dict[str, Any], evidence: dict[str, Any] | None, key: Ed25519PublicKey) -> None:
        self.decisions += 1
        where = f"case {case_id}, decision {decision.get('decision_id', '?')}"
        if error := check_decision(case_id, decision, key):
            self.errors.append(f"{where}: {error}")
            return
        if self.reviewer_keys and decision["matched_rule"] == "human_override":
            approval = self._approvals.pop(case_id, None)
            if approval is None:
                self.errors.append(f"{where}: no proven human approval stands before it")
            elif (approval.get("bundle_hash"), approval.get("policy_version")) != (
                    decision["evidence_bundle_hash"], decision["policy_version"]):
                self.errors.append(f"{where}: the human approved other evidence or another policy version")
        for error, note in (check_evidence(case_id, decision, evidence), check_policy(decision, self._policies)):
            if error:
                self.errors.append(f"{where}: {error}")
            if note:
                self.notes.append(f"{where}: {note}")


    def _person(self, where: str, record: dict[str, Any], who: str, meta: tuple[str, str, str]) -> bool:
        """Without reviewer keys nothing is proven and nothing fails: a note says so once."""
        error = check_person(record, who, meta, self.reviewer_keys)
        if not error:
            self.approvals_verified += 1
            return True
        self.approvals_not_verified += 1
        if self.reviewer_keys:
            self.errors.append(f"{where}: {error}")
        return False

    def add_override(self, case_id: str, record: dict[str, Any]) -> None:
        who = str(record.get("reviewer", ""))
        where = f"case {case_id}, answer of {who or '?'}"
        if record.get("approved") is False and (who == "system:sla" or who.startswith("kill_switch:")):
            return  # the server's own refusal: no person signed it, and it can allow nothing
        if not self._person(where, record, who, _OVERRIDE_META):
            return
        if record.get("case_id") != case_id:
            self.errors.append(f"{where}: it was signed for another case")
        elif record.get("approved") is not True:
            self._approvals.pop(case_id, None)
        elif record.get("stage") == "first_approval":
            self._first_approvers.setdefault(case_id, set()).add(who)
        elif record.get("stage") == "final" and not self._first_approvers.get(case_id, set()) - {who}:
            self.errors.append(f"{where}: the first of two approvals is not proven")
        else:
            self._approvals[case_id] = record

    def add_kill_switch(self, record: dict[str, Any]) -> None:
        who = str(record.get("operator", ""))
        self._person(f"kill switch, {record.get('action', '?')} by {who or '?'}", record, who, _KILL_SWITCH_META)


def _check_records(
    records: Iterable[Record], key: Ed25519PublicKey, reviewer_keys: dict[str, Ed25519PublicKey] | None, *, linked: bool,
) -> Report:
    """``linked`` is for a whole vault, where each record must name the one before it."""
    report = Report(reviewer_keys)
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
        elif r.event_type == "human_override":
            report.add_override(r.case_id, r.payload)
        elif r.event_type == "kill_switch":
            report.add_kill_switch(r.payload)
    if report.approvals_not_verified and not reviewer_keys:
        report.notes.append(f"{report.approvals_not_verified} human approvals or stops were not checked: give --reviewer-key")
    report.head = prev if linked else ""
    return report


def verify_export(package: Any, key: Ed25519PublicKey, reviewer_keys: dict[str, Ed25519PublicKey] | None = None) -> Report:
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
    report = _check_records(records, key, reviewer_keys, linked=False)
    report.notes.append("one case only: use --vault to check that no records are missing")
    return report


def verify_vault(
    path: Path, key: Ed25519PublicKey, expect_head: str = "", reviewer_keys: dict[str, Ed25519PublicKey] | None = None,
) -> Report:
    # Read-only: checking a vault must not be able to change it.
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT entry_id, event_type, case_id, payload, timestamp, prev_hash, entry_hash FROM vault ORDER BY seq"
        )
        report = _check_records(
            (Record(i, ev, case, _payload(raw), ts, ph, h) for i, ev, case, raw, ts, ph, h in rows),
            key, reviewer_keys, linked=True)
    finally:
        conn.close()
    if expect_head and expect_head != report.head:
        report.errors.append("last hash differs from the one you expected: records were added, removed or rebuilt")
    elif not expect_head:
        report.notes.append("without --expect-head, records cut from the end cannot be noticed")
    return report


def parse_reviewer_keys(items: list[str]) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    for item in items:
        who, sep, text = item.partition("=")
        if not sep or not who.strip() or who.strip() in keys:
            raise ValueError(f"--reviewer-key needs ID=KEY_HEX, one per person: {who!r}")
        text = text.strip()
        # A WebAuthn key stays as its registered string ("webauthn:<SPKI>").
        keys[who.strip()] = text if text.startswith("webauthn:") else parse_public_key(text)
    return keys


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check Marshall X decisions offline with a public key.")
    p.add_argument("--public-key", required=True, help="Ed25519 public key, 64 hex characters")
    p.add_argument("--reviewer-key", action="append", default=[], metavar="ID=KEY_HEX",
                   help="PUBLIC key of a reviewer, such as key:ab12cd34=...; repeatable")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--export", type=Path, help="JSON from /api/cases/<id>/export")
    source.add_argument("--vault", type=Path, help="copy of the vault SQLite file")
    p.add_argument("--expect-head", default="", help="last hash you noted at an earlier check")
    args = p.parse_args(argv)
    if args.expect_head and args.export:
        p.error("--expect-head works only with --vault")
    try:
        key = parse_public_key(args.public_key)
        reviewers = parse_reviewer_keys(args.reviewer_key)
        if args.vault:
            report = verify_vault(args.vault, key, args.expect_head, reviewers)
        else:
            report = verify_export(json.loads(args.export.read_text(encoding="utf-8")), key, reviewers)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"cannot check: {exc}", file=sys.stderr)
        return 2
    if not report.decisions:
        report.errors.append("no decisions found, so nothing was verified")
    print(json.dumps({
        "verified": report.ok, "decisions": report.decisions, "records": report.records,
        "approvals_verified": report.approvals_verified, "approvals_not_verified": report.approvals_not_verified,
        "chain_head": report.head, "errors": report.errors, "notes": report.notes,
    }, indent=2, ensure_ascii=False))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
