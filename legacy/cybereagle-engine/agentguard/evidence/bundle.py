"""BundleBuilder — assembles evidence from all collectors and freezes the bundle."""

from __future__ import annotations

import re
from typing import Any

from agentguard.evidence.collectors.base import Collector
from agentguard.evidence.collectors.geoip import GeoIPCollector
from agentguard.evidence.collectors.iam_okta import IAMCollector
from agentguard.evidence.collectors.siem_webhook import SIEMCollector
from agentguard.models import Case, EvidenceBundle, Fact, Redaction, sha256_hex

_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", _EMAIL_RE),
    ("phone", _PHONE_RE),
    ("credit_card", _CARD_RE),
]

_DEFAULT_COLLECTORS: list[Collector] = [
    SIEMCollector(),
    IAMCollector(),
    GeoIPCollector(),
]


class BundleBuilder:
    def __init__(self, collectors: list[Collector] | None = None) -> None:
        self._collectors = collectors if collectors is not None else list(_DEFAULT_COLLECTORS)

    def add_collector(self, collector: Collector) -> None:
        self._collectors.append(collector)

    def build(self, case: Case) -> EvidenceBundle:
        all_facts: list[Fact] = []
        for collector in self._collectors:
            all_facts.extend(collector.collect(case))

        bundle = EvidenceBundle(case_id=case.case_id, facts=all_facts)
        bundle = self.redact_pii(bundle)
        bundle.compute_hash()
        return bundle

    def redact_pii(self, bundle: EvidenceBundle) -> EvidenceBundle:
        redactions: list[Redaction] = []
        for fact in bundle.facts:
            fact.value, new_redactions = _redact_dict(fact.value, prefix=f"{fact.id}.")
            redactions.extend(new_redactions)
        bundle.redactions = redactions
        return bundle


def _redact_dict(data: dict[str, Any], prefix: str) -> tuple[dict[str, Any], list[Redaction]]:
    redactions: list[Redaction] = []
    out: dict[str, Any] = {}
    for key, val in data.items():
        path = f"{prefix}{key}"
        if isinstance(val, str):
            new_val, rds = _redact_string(val, path)
            out[key] = new_val
            redactions.extend(rds)
        elif isinstance(val, dict):
            nested, rds = _redact_dict(val, path + ".")
            out[key] = nested
            redactions.extend(rds)
        elif isinstance(val, list):
            new_list: list[Any] = []
            for i, item in enumerate(val):
                if isinstance(item, str):
                    new_item, rds = _redact_string(item, f"{path}[{i}]")
                    new_list.append(new_item)
                    redactions.extend(rds)
                elif isinstance(item, dict):
                    nested, rds = _redact_dict(item, f"{path}[{i}].")
                    new_list.append(nested)
                    redactions.extend(rds)
                else:
                    new_list.append(item)
            out[key] = new_list
        else:
            out[key] = val
    return out, redactions


def _redact_string(value: str, path: str) -> tuple[str, list[Redaction]]:
    redactions: list[Redaction] = []
    result = value
    for label, pattern in _PII_PATTERNS:
        for match in pattern.finditer(result):
            original = match.group()
            hashed = sha256_hex(original.encode())
            redactions.append(
                Redaction(
                    field_path=f"{path}:{label}",
                    original_hash=hashed,
                    method="sha256",
                )
            )
            result = result.replace(original, f"[REDACTED:{label}:{hashed[:8]}]", 1)
    return result, redactions
