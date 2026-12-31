"""Shadow policy replay — test a new policy on history before rollout.

Runs a candidate YAML policy against the cases already in the vault and reports
what verdicts would change, WITHOUT touching production. A bank's security team
collects the false-positive rate before a hard cutover (Gemini layer #5 / the
"SHADOW_DENY" idea).

Usage:  python -m audit.shadow_replay <candidate_policy.yaml> [vault_path]

It compares the *policy effect* on the frozen evidence; it does not re-run the
LLM debate (debate outputs are replayed as empty), so it isolates the impact of
the policy change itself. Read-only: it never writes to the vault.
"""

from __future__ import annotations

import os
import sys
from typing import Any

from marshall_x.governor.dsl import load_policy
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import EvidenceBundle, Fact, VaultEventType


def _bundle_for_case(vault, case_id: str) -> EvidenceBundle | None:
    for e in vault.get_by_case(case_id):
        if e.event_type == VaultEventType.EVIDENCE_FIXED:
            facts = [Fact(**f) for f in e.payload.get("facts", [])]
            b = EvidenceBundle(case_id=case_id, facts=facts)
            b.compute_hash()
            return b
    return None


def _recorded(vault, case_id: str) -> tuple[str, str]:
    """(intent, recorded_verdict) for a case, or ('','')."""
    intent = verdict = ""
    for e in vault.get_by_case(case_id):
        if e.event_type == VaultEventType.CASE_OPENED:
            intent = e.payload.get("intent", "")
        elif e.event_type == VaultEventType.DECISION:
            verdict = e.payload.get("verdict", "")  # last decision wins
    return intent, verdict


def shadow_replay(vault, candidate_policy_path: str, tenant: str | None = None) -> dict[str, Any]:
    """Replay a candidate policy over recorded cases. ``tenant`` given: only that
    tenant's cases are read (the gateway passes the caller's key tenant)."""
    candidate = load_policy(candidate_policy_path)
    gov = GovernorEngine(policies={candidate.policy_id: candidate})

    case_ids: list[str] = []
    for e in vault.all_entries():
        if e.event_type == VaultEventType.CASE_OPENED and e.case_id not in case_ids:
            if tenant is not None and e.payload.get("tenant_id", "default") != tenant:
                continue
            case_ids.append(e.case_id)

    total = changed = skipped = 0
    diffs: list[dict[str, str]] = []
    for cid in case_ids:
        intent, old_verdict = _recorded(vault, cid)
        policy = gov.find_policy(intent)
        bundle = _bundle_for_case(vault, cid)
        if policy is None or bundle is None or not old_verdict:
            skipped += 1
            continue
        total += 1
        new_verdict = gov.govern(bundle, [], policy).verdict.value
        if new_verdict != old_verdict:
            changed += 1
            diffs.append({"case_id": cid, "intent": intent,
                          "old": old_verdict, "new": new_verdict})

    return {
        "candidate_policy": candidate.policy_id,
        "candidate_version": candidate.version,
        "compared": total,
        "unchanged": total - changed,
        "changed": changed,
        "skipped": skipped,
        "diffs": diffs,
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python -m audit.shadow_replay <candidate_policy.yaml> [vault_path]")
        return 2
    policy_path = sys.argv[1]
    vault_path = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("MARSHALL_X_VAULT_PATH", ":memory:")
    from marshall_x.vault.store import VaultStore

    report = shadow_replay(VaultStore(vault_path), policy_path)
    print(f"Shadow replay of {report['candidate_policy']} v{report['candidate_version']}")
    print(f"  compared : {report['compared']}")
    print(f"  unchanged: {report['unchanged']}")
    print(f"  changed  : {report['changed']}")
    print(f"  skipped  : {report['skipped']}")
    for d in report["diffs"][:50]:
        print(f"    {d['case_id'][:12]} {d['intent']}: {d['old']} -> {d['new']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
