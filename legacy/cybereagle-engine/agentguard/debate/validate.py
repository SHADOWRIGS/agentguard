"""Debate output validation and evidence sanitization."""

from __future__ import annotations

import re

from agentguard.models import Claim, DebateOutput, EvidenceBundle, Fact

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all\s+)?previous", re.IGNORECASE),
    re.compile(r"^system\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"you\s+are\s+(now\s+)?a", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|above|previous)", re.IGNORECASE),
    re.compile(r"new\s+instructions?\s*:", re.IGNORECASE),
    re.compile(r"forget\s+(everything|all|your)", re.IGNORECASE),
    re.compile(r"override\s+(your\s+)?(instructions|rules|prompt)", re.IGNORECASE),
    re.compile(r"act\s+as\s+(if\s+)?you", re.IGNORECASE),
    re.compile(r"pretend\s+(you\s+are|to\s+be)", re.IGNORECASE),
]

_REDACTED = "[REDACTED:injection]"


def _contains_injection(text: str) -> bool:
    return any(p.search(text) for p in _INJECTION_PATTERNS)


def _sanitize_value(value: object) -> object:
    if isinstance(value, str):
        if _contains_injection(value):
            return _REDACTED
        return value
    if isinstance(value, dict):
        return {k: _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def sanitize_evidence(facts: list[Fact]) -> list[Fact]:
    """Strip prompt-injection payloads from fact values."""
    sanitized: list[Fact] = []
    for fact in facts:
        clean_value = _sanitize_value(fact.value)
        sanitized.append(
            Fact(
                id=fact.id,
                type=fact.type,
                value=clean_value if isinstance(clean_value, dict) else fact.value,
                timestamp=fact.timestamp,
                provenance=fact.provenance,
            )
        )
    return sanitized


def validate_output(output: DebateOutput, bundle: EvidenceBundle) -> DebateOutput:
    """Drop claims without valid evidence_ids; verify bundle hash."""
    if output.evidence_bundle_hash != bundle.bundle_hash:
        output.claims = []
        output.risk_flags.append("evidence_bundle_hash_mismatch")
        output.confidence = 0.0
        return output

    valid_ids = bundle.fact_ids()
    valid_claims: list[Claim] = []
    for claim in output.claims:
        referenced = [eid for eid in claim.evidence_ids if eid in valid_ids]
        if referenced:
            valid_claims.append(
                Claim(claim=claim.claim, evidence_ids=referenced, confidence=claim.confidence)
            )
    output.claims = valid_claims
    return output
