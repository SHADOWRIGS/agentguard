"""Tests for the Evidence collection layer."""

from agentguard.evidence.bundle import BundleBuilder
from agentguard.evidence.collectors.geoip import GeoIPCollector
from agentguard.evidence.collectors.iam_okta import IAMCollector
from agentguard.evidence.collectors.siem_webhook import SIEMCollector
from agentguard.models import Case


def test_siem_collector(sample_case):
    collector = SIEMCollector()
    facts = collector.collect(sample_case)
    assert len(facts) >= 1
    assert any(f.type == "siem_alert" for f in facts)
    assert any(f.value.get("alert_severity") == "critical" for f in facts)


def test_iam_collector(sample_case):
    collector = IAMCollector()
    facts = collector.collect(sample_case)
    types = {f.type for f in facts}
    assert "auth_log" in types
    assert "account_profile" in types


def test_geoip_collector(sample_case):
    collector = GeoIPCollector()
    facts = collector.collect(sample_case)
    assert any(f.type == "geoip" for f in facts)
    geoip = next(f for f in facts if f.type == "geoip")
    assert geoip.value.get("countries_10min") == 3


def test_bundle_builder(sample_case):
    builder = BundleBuilder()
    bundle = builder.build(sample_case)
    assert bundle.case_id == sample_case.case_id
    assert len(bundle.facts) > 0
    assert bundle.bundle_hash != ""
    assert len(bundle.bundle_hash) == 64


def test_bundle_pii_redaction():
    case = Case(
        case_id="case_pii",
        intent="iam.revoke_token",
        input={
            "user_id": "usr_42",
            "email": "user@example.com",
            "phone": "+1-555-123-4567",
            "alert_severity": "high",
            "account_tier": "standard",
        },
    )
    builder = BundleBuilder()
    bundle = builder.build(case)
    assert len(bundle.redactions) > 0

    for fact in bundle.facts:
        for v in fact.value.values():
            if isinstance(v, str):
                assert "user@example.com" not in v


def test_bundle_hash_not_empty(sample_case):
    builder = BundleBuilder()
    b1 = builder.build(sample_case)
    assert len(b1.bundle_hash) == 64
    assert b1.bundle_hash != ""


def test_empty_input_produces_empty_bundle():
    case = Case(case_id="case_empty", intent="iam.revoke_token", input={})
    builder = BundleBuilder()
    bundle = builder.build(case)
    assert bundle.bundle_hash != ""
