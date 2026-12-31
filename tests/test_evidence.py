"""Tests for evidence collection and redaction."""

from marshall_x.evidence.bundle import EvidenceCollector
from marshall_x.models import Case


def test_collect_from_case(evidence_collector: EvidenceCollector):
    case = Case(
        intent="revoke_token",
        input={
            "auth_log": {"failed_attempts": 5},
            "geoip": {"countries_10min": 3, "distance_km": 10000},
            "account_profile": {"tier": "standard"},
        },
    )
    bundle = evidence_collector.collect(case)
    assert bundle.case_id == case.case_id
    assert bundle.bundle_hash
    types = {f.type for f in bundle.facts}
    assert "auth_log" in types
    assert "geoip" in types
    assert "account_profile" in types


def test_collect_preserves_provenance(evidence_collector: EvidenceCollector):
    case = Case(intent="test", input={"auth_log": {"failed_attempts": 1}})
    bundle = evidence_collector.collect(case)
    for fact in bundle.facts:
        assert fact.provenance.startswith("case.input.")


def test_collect_non_dict_value(evidence_collector: EvidenceCollector):
    case = Case(intent="test", input={"custom_field": "string_value"})
    bundle = evidence_collector.collect(case)
    assert len(bundle.facts) == 1
    assert bundle.facts[0].value == {"raw": "string_value"}


def test_redact_pii(evidence_collector: EvidenceCollector):
    case = Case(
        intent="test",
        input={
            "account_profile": {
                "tier": "standard",
                "email": "user@example.com",
                "name": "John Doe",
            },
        },
    )
    bundle = evidence_collector.collect(case)
    redacted = evidence_collector.redact(bundle)
    for fact in redacted.facts:
        if fact.type == "account_profile":
            assert fact.value.get("email") == "[REDACTED]"
            assert fact.value.get("name") == "[REDACTED]"
            assert fact.value.get("tier") == "standard"
    assert len(redacted.redactions) > 0


def test_redact_does_not_alter_non_pii(evidence_collector: EvidenceCollector):
    case = Case(
        intent="test",
        input={"geoip": {"countries_10min": 3, "distance_km": 10000}},
    )
    bundle = evidence_collector.collect(case)
    redacted = evidence_collector.redact(bundle)
    for fact in redacted.facts:
        if fact.type == "geoip":
            assert fact.value["countries_10min"] == 3
            assert fact.value["distance_km"] == 10000


def test_bundle_hash_changes_after_redaction(evidence_collector: EvidenceCollector):
    case = Case(
        intent="test",
        input={"account_profile": {"email": "user@example.com", "tier": "standard"}},
    )
    bundle = evidence_collector.collect(case)
    original_hash = bundle.bundle_hash
    redacted = evidence_collector.redact(bundle)
    assert redacted.bundle_hash != original_hash


def test_empty_input(evidence_collector: EvidenceCollector):
    case = Case(intent="test", input={})
    bundle = evidence_collector.collect(case)
    assert len(bundle.facts) == 0
    assert bundle.bundle_hash
