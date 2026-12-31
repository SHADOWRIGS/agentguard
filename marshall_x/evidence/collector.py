"""Evidence collection and bundle creation."""

from __future__ import annotations

import logging
import re
from typing import Any

from marshall_x.models import Case, EvidenceBundle, Fact

logger = logging.getLogger(__name__)

# Facts collected from the (untrusted) case request body carry this provenance.
UNTRUSTED_PROVENANCE = "case_input"

# Approval / attestation fields must NEVER be self-asserted through the untrusted
# case input — only an authenticated approval flow may attest them. Collecting
# them as facts would let a caller lift a deny rule by sending, e.g.,
# {"manager_approval": true} or {"has_manager_ack": true}. They are dropped here.
_FORBIDDEN_INPUT_KEYS = {
    "has_manager_ack",
    "manager_ack",
    "manager_approval",
    "dpo_approval",
    "reviewer",
    "reviewer_signature",
    "approved",
    "approval",
    "human_override",
}


def bundle_is_trusted(bundle: EvidenceBundle) -> bool:
    """True only if the bundle carries at least one fact from a trusted source
    (a server-side collector / signed upstream event), not just self-asserted
    request-body input. With only ``case_input`` facts this is False, so the
    gateway refuses to auto-execute a real action on self-asserted evidence."""
    return any(
        not (f.provenance or "").startswith("case") and f.provenance != UNTRUSTED_PROVENANCE
        for f in bundle.facts
    )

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


def redact_pii(value: Any) -> tuple[Any, list[str]]:
    """Redact PII in an arbitrary JSON-like value (returns a cleaned copy and
    the placeholders applied). Delegates to :mod:`marshall_x.vault.pii`: email,
    phone, Luhn-checked cards, mod-97-checked IBAN / SEPA creditor ids,
    passport and ICD-10 codes in context, and values under sensitive field
    names. Evidence facts keep the narrower in-place ``_redact_value`` because
    the governor still has to read fields such as an IBAN to decide."""
    from marshall_x.vault.pii import redact_pii as _full

    return _full(value)


class EvidenceCollector:
    """Collects facts from case input and builds an evidence bundle."""

    async def collect(self, case: Case) -> EvidenceBundle:
        facts: list[Fact] = []
        for key, value in case.input.items():
            if key == "intent":
                continue
            if key in _FORBIDDEN_INPUT_KEYS:
                # Self-asserted approval field — drop it so it cannot lift a deny
                # rule. A real approval only ever comes from the authenticated
                # /api/approvals flow, never from the case body.
                logger.warning(
                    "dropping self-asserted approval field %r from case input (case %s)",
                    key,
                    case.case_id,
                )
                continue
            if isinstance(value, dict):
                facts.append(Fact(type=key, value=value, provenance=UNTRUSTED_PROVENANCE))
            else:
                facts.append(Fact(type=key, value={"raw": value}, provenance=UNTRUSTED_PROVENANCE))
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
