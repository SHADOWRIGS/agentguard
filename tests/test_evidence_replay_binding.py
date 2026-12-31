"""Anti-replay: evidence is bound to its case.

The evidence bundle hash now covers the ``case_id`` as well as the facts, so a
frozen bundle (and anything that binds its hash — a signed decision's
``evidence_bundle_hash`` or a reviewer's approval ``bundle_hash``) cannot be
lifted from one case and replayed onto a different case that carries identical
facts. Maps to the red-team chain "повтор / подделка улик".
"""

from __future__ import annotations

from marshall_x.models import EvidenceBundle, Fact


def _facts() -> list[Fact]:
    # Same id/timestamp on both bundles so ONLY the case_id differs — otherwise
    # the per-fact uuid/timestamp would mask the binding we are testing.
    return [
        Fact(
            id="f-fixed",
            type="siem_alert",
            value={"severity": "critical"},
            provenance="case.input.siem_alert",
            timestamp="2026-01-01T00:00:00+00:00",
        )
    ]


def test_identical_facts_different_case_give_different_hash():
    a = EvidenceBundle(case_id="case-A", facts=_facts())
    b = EvidenceBundle(case_id="case-B", facts=_facts())
    ha = a.compute_hash()
    hb = b.compute_hash()
    assert ha and hb
    assert ha != hb, "identical facts in two cases must not share an evidence hash"


def test_same_case_same_facts_is_deterministic():
    a = EvidenceBundle(case_id="case-A", facts=_facts())
    b = EvidenceBundle(case_id="case-A", facts=_facts())
    assert a.compute_hash() == b.compute_hash()


def test_approval_bundle_hash_does_not_match_a_twin_case():
    """A reviewer approval binds the bundle_hash of the case it was granted on.
    Reconstructing the 'same' evidence under another case_id yields a different
    hash, so the approval cannot be replayed onto the twin case."""
    granted = EvidenceBundle(case_id="real-case", facts=_facts())
    granted_hash = granted.compute_hash()

    replayed = EvidenceBundle(case_id="attacker-case", facts=_facts())
    assert replayed.compute_hash() != granted_hash
