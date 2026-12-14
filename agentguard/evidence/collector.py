"""Evidence collection and bundle creation."""

from __future__ import annotations

import re
from typing import Any

from agentguard.models import Case, EvidenceBundle, Fact


_PII_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"), "[EMAIL_REDACTED]"),
    (re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"), "[PHONE_REDACTED]"),
    (re.compile(r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b"), "[CARD_REDACTED]"),
]


def _redact_value(value: Any) -> tuple[Any, list[str]]:
    redactions: list[str] = []
    if isinstance(value, str):
        for pattern, replacement in _PII_PATTERNS:
            if pattern.search(value):
                redactions.append(replacement)
                value = pattern.sub(replacement, value)
    elif isinstance(value, dict):
        for k, v in value.items():
            new_v, r = _redact_value(v)
            value[k] = new_v
            redactions.extend(r)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            new_v, r = _redact_value(v)
            value[i] = new_v
            redactions.extend(r)
    return value, redactions


class EvidenceCollector:
    """Collects facts from case input and builds an evidence bundle."""

    async def collect(self, case: Case) -> EvidenceBundle:
        facts: list[Fact] = []
        for key, value in case.input.items():
            if key == "intent":
                continue
            if isinstance(value, dict):
                facts.append(Fact(type=key, value=value, provenance="case_input"))
            else:
                facts.append(Fact(type=key, value={"raw": value}, provenance="case_input"))
        bundle = EvidenceBundle(case_id=case.case_id, facts=facts)
        bundle.compute_hash()
        return bundle

    def redact(self, bundle: EvidenceBundle) -> EvidenceBundle:
        all_redactions: list[str] = []
        for fact in bundle.facts:
            _, redactions = _redact_value(fact.value)
            all_redactions.extend(redactions)
        bundle.redactions = list(set(all_redactions))
        bundle.compute_hash()
        return bundle
