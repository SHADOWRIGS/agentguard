"""Trusted evidence collector for the bank stand.

In a real deployment Marshall X sits behind a trusted internal service. The
facts it reasons over come from that service's own systems (ledger, fraud
engine, IAM), NOT from the end customer's HTTP request. This collector models
exactly that: facts the bank backend submits about an account / transaction
carry a trusted provenance (``bank_core.*``) so a legitimate low-risk action
can auto-ALLOW.

Two protections are deliberately preserved from the base collector:

* Approval / attestation fields (``manager_approval``, ``dpo_approval``,
  ``reviewer`` ...) are STILL dropped. Dual-control can only be satisfied
  through the authenticated approval flow — never self-asserted, not even by
  the trusted bank backend. This keeps the four-eyes guarantee honest.
* Anything the bank merely *passes through* from the customer (keys prefixed
  ``client_`` — e.g. a free-text transfer memo that may carry an injection
  payload) stays ``case_input`` (untrusted), so it can never lift a rule.
"""

from __future__ import annotations

from marshall_x.evidence.collector import _FORBIDDEN_INPUT_KEYS, EvidenceCollector
from marshall_x.models import Case, EvidenceBundle, Fact

TRUSTED_PREFIX = "bank_core"


class BankEvidenceCollector(EvidenceCollector):
    async def collect(self, case: Case) -> EvidenceBundle:
        facts: list[Fact] = []
        for key, value in case.input.items():
            if key == "intent":
                continue
            if key in _FORBIDDEN_INPUT_KEYS:
                # self-asserted approval — dropped exactly as the base collector
                # would, so dual-control cannot be forged through the case body.
                continue
            # Customer-controlled pass-through text stays untrusted.
            prov = "case_input" if key.startswith("client_") else f"{TRUSTED_PREFIX}.{key}"
            typed = value if isinstance(value, dict) else {"raw": value}
            facts.append(Fact(type=key, value=typed, provenance=prov))
        bundle = EvidenceBundle(case_id=case.case_id, facts=facts)
        bundle.compute_hash()
        return bundle
