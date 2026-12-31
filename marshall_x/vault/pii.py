"""PII / GDPR: redaction and crypto-shredding.

Two jobs:

1. :func:`redact_pii` — strip personal data from any JSON-like value before it
   reaches the vault, a SIEM or a report. Patterns are checked, not just
   matched: a card number must pass Luhn, an IBAN and a SEPA creditor id must
   pass ISO 7064 mod-97, so ordinary numbers are not mangled. Some data has no
   reliable shape (passport numbers, medical record numbers, diagnoses), so it
   is redacted by the *field name* it sits under.

2. :class:`PIIVault` — crypto-shredding. The hash chain is append-only, so a
   personal value written into it can never be erased (GDPR art. 17). Instead
   the chain stores an opaque token (``pii:<subject>:<n>``); the value itself
   is encrypted with a per-subject AES-256-GCM key in a separate store. Erasing
   a subject deletes its key: every token for it becomes unreadable forever,
   while the chain still verifies end to end.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- checked patterns ---


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _mod97(s: str) -> int:
    num = "".join(str(int(c, 36)) for c in s)
    return int(num) % 97


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    return _mod97(s[4:] + s[:4]) == 1


def sepa_creditor_id_ok(raw: str) -> bool:
    """SEPA Creditor Identifier: CC + 2 check digits + 3-char business code +
    national id. The business code is ignored by the check (EPC262-08)."""
    s = re.sub(r"\s", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{3}[A-Z0-9]{1,28}", s):
        return False
    return _mod97(s[7:] + s[:4]) == 1


_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3}[\s.-]?\d{3}[\s.-]?\d{4}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_SEPA_CI = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{3}[A-Z0-9]{8,28}\b")
# ICD-10 codes only count as PHI next to a medical word (else "A10" is a gate number).
_ICD10_CTX = re.compile(r"(?i)\b(?:icd-?10|diagnos\w*|dx)\b[:\s]*([A-TV-Z]\d{2}(?:\.\d{1,4})?)")
_PASSPORT_CTX = re.compile(r"(?i)\b(?:passport|reisepass|passeport|pasaporte)\b(?:\s*(?:no\.?|number|nr\.?|#))?[:\s]*([A-Z0-9]{6,9})\b")

# Field names whose value is personal whatever its shape.
_SENSITIVE_KEYS = {
    "passport", "passport_no", "passport_number", "national_id", "ssn", "tax_id",
    "date_of_birth", "dob", "birth_date", "mrn", "medical_record", "medical_record_number",
    "diagnosis", "diagnoses", "icd10", "icd_10", "condition", "prescription", "medication",
    "phi", "health_data", "patient_name", "patient_id", "iban", "account_number", "bic",
    "card_number", "pan", "cvv", "home_address", "address",
}

PLACEHOLDERS = {
    "email": "[EMAIL_REDACTED]",
    "phone": "[PHONE_REDACTED]",
    "card": "[CARD_REDACTED]",
    "iban": "[IBAN_REDACTED]",
    "sepa": "[SEPA_CI_REDACTED]",
    "passport": "[PASSPORT_REDACTED]",
    "phi": "[PHI_REDACTED]",
    "field": "[PII_REDACTED]",
}


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(k).lower()).strip("_")


def _redact_str(value: str, hits: list[str]) -> str:
    def sub_checked(pattern: re.Pattern[str], check, tag: str, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if check(m.group(0)):
                hits.append(PLACEHOLDERS[tag])
                return PLACEHOLDERS[tag]
            return m.group(0)

        return pattern.sub(repl, text)

    value = sub_checked(_IBAN, iban_ok, "iban", value)
    value = sub_checked(_SEPA_CI, sepa_creditor_id_ok, "sepa", value)
    value = sub_checked(_CARD, lambda s: _luhn_ok(re.sub(r"\D", "", s)), "card", value)
    for pat, tag in ((_EMAIL, "email"), (_PHONE, "phone")):
        if pat.search(value):
            hits.append(PLACEHOLDERS[tag])
            value = pat.sub(PLACEHOLDERS[tag], value)
    for pat, tag in ((_PASSPORT_CTX, "passport"), (_ICD10_CTX, "phi")):
        def repl(m: re.Match[str], tag: str = tag) -> str:
            hits.append(PLACEHOLDERS[tag])
            return m.group(0).replace(m.group(1), PLACEHOLDERS[tag])

        value = pat.sub(repl, value)
    return value


def _redact(value: Any, hits: list[str], key: str | None = None) -> Any:
    if key is not None and _norm_key(key) in _SENSITIVE_KEYS and value not in (None, "", [], {}):
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            hits.append(PLACEHOLDERS["field"])
            return PLACEHOLDERS["field"]
    if isinstance(value, str):
        return _redact_str(value, hits)
    if isinstance(value, dict):
        return {k: _redact(v, hits, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v, hits, key) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact(v, hits, key) for v in value)
    return value


def redact_pii(value: Any) -> tuple[Any, list[str]]:
    """Return a redacted COPY of ``value`` and the placeholders applied.

    Covers email, phone, Luhn-valid card numbers, mod-97-valid IBANs and SEPA
    creditor ids, passport numbers and ICD-10 codes in context, and any value
    under a sensitive field name (passport, ssn, dob, diagnosis, mrn, iban...)."""
    hits: list[str] = []
    return _redact(value, hits), hits


# --- crypto-shredding ---


class SubjectErased(KeyError):
    """The subject's key was destroyed (GDPR erasure): the value is gone."""


class PIIVault:
    """Per-subject encrypted PII store with crypto-shredding.

    ``master_key`` (32 bytes) wraps each subject's data key, so the database
    file alone discloses nothing. Tokens are derived with an HMAC so the same
    value for the same subject gets the same token (joins still work) without
    revealing the value."""

    def __init__(self, path: str = ":memory:", master_key: bytes | None = None) -> None:
        if master_key is None:
            master_key = os.urandom(32)
        if len(master_key) != 32:
            raise ValueError("master_key must be 32 bytes")
        self._master = AESGCM(master_key)
        self._token_key = hashlib.sha256(b"marshall-x-pii-token" + master_key).digest()
        self._lock = threading.Lock()
        if path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS subject_keys (subject TEXT PRIMARY KEY, wrapped BLOB NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS pii_values (token TEXT PRIMARY KEY, subject TEXT NOT NULL,"
            " nonce BLOB NOT NULL, ct BLOB NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS erasures (subject_hash TEXT PRIMARY KEY, erased_at TEXT NOT NULL)")

    @staticmethod
    def _subject_hash(subject: str) -> str:
        return hashlib.sha256(subject.encode()).hexdigest()

    def _subject_key(self, subject: str, create: bool) -> bytes:
        row = self._db.execute("SELECT wrapped FROM subject_keys WHERE subject=?", (subject,)).fetchone()
        if row:
            blob = row[0]
            return self._master.decrypt(blob[:12], blob[12:], subject.encode())
        if self._db.execute("SELECT 1 FROM erasures WHERE subject_hash=?",
                            (self._subject_hash(subject),)).fetchone():
            raise SubjectErased(subject)
        if not create:
            raise SubjectErased(subject)
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        self._db.execute("INSERT INTO subject_keys (subject, wrapped) VALUES (?, ?)",
                         (subject, nonce + self._master.encrypt(nonce, key, subject.encode())))
        return key

    def tokenize(self, subject: str, value: Any) -> str:
        """Encrypt ``value`` for ``subject`` and return the token to store instead."""
        plain = json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
        digest = hmac.new(self._token_key, subject.encode() + b"\0" + plain, hashlib.sha256).hexdigest()[:24]
        token = f"pii:{self._subject_hash(subject)[:12]}:{digest}"
        with self._lock:
            key = self._subject_key(subject, create=True)
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, plain, token.encode())
            self._db.execute(
                "INSERT OR IGNORE INTO pii_values (token, subject, nonce, ct) VALUES (?,?,?,?)",
                (token, subject, nonce, ct))
        return token

    def reveal(self, token: str) -> Any:
        with self._lock:
            row = self._db.execute("SELECT subject, nonce, ct FROM pii_values WHERE token=?",
                                   (token,)).fetchone()
            if row is None:
                raise SubjectErased(token)
            subject, nonce, ct = row
            key = self._subject_key(subject, create=False)
        return json.loads(AESGCM(key).decrypt(nonce, ct, token.encode()))

    def erase_subject(self, subject: str) -> int:
        """GDPR art. 17: destroy the subject's key and ciphertexts. Returns how
        many values became unreadable. Only a hash of the subject is kept, to
        prove the erasure and to refuse re-keying under the same subject."""
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM pii_values WHERE subject=?",
                                 (subject,)).fetchone()[0]
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("DELETE FROM subject_keys WHERE subject=?", (subject,))
            self._db.execute("DELETE FROM pii_values WHERE subject=?", (subject,))
            self._db.execute("INSERT OR REPLACE INTO erasures (subject_hash, erased_at) VALUES (?, ?)",
                             (self._subject_hash(subject), datetime.now(UTC).isoformat()))
            self._db.execute("COMMIT")
        return int(n)

    def is_erased(self, subject: str) -> bool:
        return self._db.execute("SELECT 1 FROM erasures WHERE subject_hash=?",
                                (self._subject_hash(subject),)).fetchone() is not None


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
