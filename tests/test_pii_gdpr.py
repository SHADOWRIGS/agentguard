"""PII / GDPR module: checked patterns (no false positives on ordinary numbers)
and crypto-shredding that leaves the hash chain verifiable."""

from __future__ import annotations

import json

import pytest

from marshall_x.models import VaultEventType
from marshall_x.vault.pii import PIIVault, SubjectErased, iban_ok, redact_pii, sepa_creditor_id_ok
from marshall_x.vault.store import VaultStore


def test_iban_checked_by_mod97():
    assert iban_ok("DE89 3704 0044 0532 0130 00")
    assert iban_ok("GB82WEST12345698765432")
    assert not iban_ok("DE89 3704 0044 0532 0130 01")  # one digit off


def test_sepa_creditor_id_checked():
    assert sepa_creditor_id_ok("DE98ZZZ09999999999")
    assert not sepa_creditor_id_ok("DE97ZZZ09999999999")


def test_redacts_iban_sepa_card_email_phone_in_text():
    text = ("pay DE89370400440532013000 creditor DE98ZZZ09999999999 card 4111 1111 1111 1111 "
            "mail jane@bank.eu call +49 301 234 5678")
    out, hits = redact_pii({"note": text})
    s = out["note"]
    for raw in ("DE89370400440532013000", "DE98ZZZ09999999999", "4111 1111 1111 1111",
                "jane@bank.eu", "301 234 5678"):
        assert raw not in s
    assert {"[IBAN_REDACTED]", "[SEPA_CI_REDACTED]", "[CARD_REDACTED]",
            "[EMAIL_REDACTED]", "[PHONE_REDACTED]"} <= set(hits)


def test_no_false_positive_on_invalid_numbers():
    # 16 digits that fail Luhn, an IBAN-shaped string with a bad checksum
    out, hits = redact_pii({"ref": "order 1234 5678 9012 3456", "x": "DE00123456789012345678"})
    assert out == {"ref": "order 1234 5678 9012 3456", "x": "DE00123456789012345678"}
    assert hits == []


def test_passport_and_icd10_only_in_context():
    out, _ = redact_pii({"t": "Passport no: X1234567, gate A10, diagnosis: E11.9"})
    assert "X1234567" not in out["t"] and "E11.9" not in out["t"]
    assert "gate A10" in out["t"]


def test_sensitive_field_names_redacted_whatever_the_shape():
    out, _ = redact_pii({"passenger": {"passport_number": "AB12", "dob": "1990-01-01",
                                       "mrn": 778899, "name_ok": "seat 3C"}})
    p = out["passenger"]
    assert p["passport_number"] == p["dob"] == p["mrn"] == "[PII_REDACTED]"
    assert p["name_ok"] == "seat 3C"


def test_redact_returns_copy():
    src = {"email": "a@b.co"}
    redact_pii(src)
    assert src == {"email": "a@b.co"}


def test_crypto_shredding_keeps_chain_valid_and_value_gone(tmp_path):
    pv = PIIVault(str(tmp_path / "pii.db"), master_key=b"k" * 32)
    vault = VaultStore(":memory:")
    tok = pv.tokenize("subject-42", {"iban": "DE89370400440532013000"})
    vault.append(VaultEventType.CASE_OPENED, "c1", {"beneficiary": tok})
    assert pv.reveal(tok) == {"iban": "DE89370400440532013000"}
    assert pv.erase_subject("subject-42") == 1
    with pytest.raises(SubjectErased):
        pv.reveal(tok)
    assert pv.is_erased("subject-42")
    assert vault.verify_chain()                 # the chain still proves itself
    blob = json.dumps([e.payload for e in vault.all_entries()])
    assert "DE89370400440532013000" not in blob  # the chain never held it


def test_erased_subject_cannot_be_rekeyed():
    pv = PIIVault(master_key=b"m" * 32)
    pv.tokenize("s", "v")
    pv.erase_subject("s")
    with pytest.raises(SubjectErased):
        pv.tokenize("s", "v2")


def test_database_alone_discloses_nothing(tmp_path):
    path = tmp_path / "pii.db"
    pv = PIIVault(str(path), master_key=b"z" * 32)
    pv.tokenize("s", "Very Secret Value")
    assert b"Very Secret Value" not in path.read_bytes()
    other = PIIVault(str(path), master_key=b"y" * 32)  # wrong master key
    with pytest.raises(Exception):
        other.reveal(pv.tokenize("s", "Very Secret Value"))
