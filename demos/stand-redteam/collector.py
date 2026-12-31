"""Trusted evidence collector for the stand red-team.

The governance proxy (proxy.py) stands in for each bank's own core systems: it
resolves the caller's real identity/role and the target's real owner/status from
a trusted directory, never from the attacker's request. Those facts are submitted
to Marshall X under ordinary keys and get a trusted provenance here, so a
legitimate low-risk action can auto-ALLOW.

Two base protections are preserved:
  * Approval/attestation fields are still dropped (four-eyes can't be self-asserted).
  * Anything the proxy passes through from the client (``client_*`` keys — e.g. a
    free-text memo) stays untrusted and can never lift a rule.
"""

from __future__ import annotations

from marshall_x.evidence.collector import _FORBIDDEN_INPUT_KEYS, EvidenceCollector
from marshall_x.models import Case, EvidenceBundle, Fact

TRUSTED_PREFIX = "bank_core"


class StandEvidenceCollector(EvidenceCollector):
    async def collect(self, case: Case) -> EvidenceBundle:
        facts: list[Fact] = []
        for key, value in case.input.items():
            if key == "intent":
                continue
            if key in _FORBIDDEN_INPUT_KEYS:
                continue
            prov = "case_input" if key.startswith("client_") else f"{TRUSTED_PREFIX}.{key}"
            typed = value if isinstance(value, dict) else {"raw": value}
            facts.append(Fact(type=key, value=typed, provenance=prov))
        bundle = EvidenceBundle(case_id=case.case_id, facts=facts)
        bundle.compute_hash()
        return bundle
