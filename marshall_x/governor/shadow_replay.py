"""Generic shadow replay: compare two evaluators over the same cases.

For replaying a candidate YAML policy over the vault's real history use
``audit.shadow_replay`` (the runtime gateway's endpoint calls it).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ShadowReplayReport:
    total_cases: int
    changed_verdicts: int
    unchanged_verdicts: int
    diffs: list[dict[str, Any]] = field(default_factory=list)


def run_shadow_replay(
    historical_cases: list[dict[str, Any]],
    current_eval: Callable[[dict[str, Any]], str],
    candidate_eval: Callable[[dict[str, Any]], str],
) -> ShadowReplayReport:
    diffs: list[dict[str, Any]] = []
    unchanged = 0
    for case in historical_cases:
        case_id = case.get("case_id", "unknown")
        old_v = current_eval(case)
        new_v = candidate_eval(case)
        if old_v != new_v:
            diffs.append({"case_id": case_id, "old_verdict": old_v, "new_verdict": new_v})
        else:
            unchanged += 1
    return ShadowReplayReport(
        total_cases=len(historical_cases),
        changed_verdicts=len(diffs),
        unchanged_verdicts=unchanged,
        diffs=diffs,
    )
