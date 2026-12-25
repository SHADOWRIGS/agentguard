"""Tests for core domain models."""

from agentguard.models import (
    Case,
    EvidenceBundle,
    Fact,
    VaultEntry,
    VaultEventType,
    canonical_json,
    sha256_hex,
)


def test_fact_creation():
    f = Fact(type="siem_alert", value={"severity": "critical"}, provenance="test")
    assert f.id.startswith("ev_")
    assert f.type == "siem_alert"
    assert f.value["severity"] == "critical"


def test_evidence_bundle_hash():
    facts = [
        Fact(id="ev_1", type="test", value={"a": 1}),
        Fact(id="ev_2", type="test", value={"b": 2}),
    ]
    bundle = EvidenceBundle(case_id="case_x", facts=facts)
    h1 = bundle.compute_hash()
    assert len(h1) == 64
    h2 = bundle.compute_hash()
    assert h1 == h2


def test_evidence_bundle_fact_ids():
    facts = [
        Fact(id="ev_a", type="t", value={}),
        Fact(id="ev_b", type="t", value={}),
    ]
    bundle = EvidenceBundle(case_id="c", facts=facts)
    assert bundle.fact_ids() == {"ev_a", "ev_b"}


def test_evidence_bundle_facts_by_type():
    facts = [
        Fact(id="ev_1", type="geoip", value={}),
        Fact(id="ev_2", type="auth_log", value={}),
        Fact(id="ev_3", type="geoip", value={}),
    ]
    bundle = EvidenceBundle(case_id="c", facts=facts)
    assert len(bundle.facts_by_type("geoip")) == 2
    assert len(bundle.facts_by_type("auth_log")) == 1
    assert len(bundle.facts_by_type("missing")) == 0


def test_vault_entry_hash_chain():
    e1 = VaultEntry(event_type=VaultEventType.CASE_OPENED, case_id="c1", data={"a": 1})
    e1.compute_hash()
    assert len(e1.entry_hash) == 64

    e2 = VaultEntry(
        event_type=VaultEventType.EVIDENCE_FIXED,
        case_id="c1",
        data={"b": 2},
        prev_hash=e1.entry_hash,
    )
    e2.compute_hash()
    assert e2.prev_hash == e1.entry_hash
    assert e2.entry_hash != e1.entry_hash


def test_canonical_json_deterministic():
    a = canonical_json({"z": 1, "a": 2})
    b = canonical_json({"a": 2, "z": 1})
    assert a == b


def test_sha256_hex():
    h = sha256_hex(b"hello")
    assert len(h) == 64
    assert h == sha256_hex(b"hello")
    assert h != sha256_hex(b"world")


def test_case_defaults():
    c = Case(intent="iam.revoke_token")
    assert c.case_id.startswith("case_")
    assert c.tenant_id == "default"
    assert c.intent == "iam.revoke_token"
