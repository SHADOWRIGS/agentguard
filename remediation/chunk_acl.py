"""Per-chunk access control for RAG retrieval.

A user in department A must not pull, via an AI agent, a document chunk marked
for department B. Filters retrieved chunks by role and clearance before they
ever reach the model.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass
class ACLFilterReport:
    allowed_chunks: list[dict] = field(default_factory=list)
    denied_count: int = 0


def filter_chunks_by_acl(
    chunks: Iterable[dict],
    *,
    user_roles: set[str],
    user_clearance: int = 0,
) -> ACLFilterReport:
    """Chunk format::

        {"content": "...", "allowed_roles": ["risk", "compliance"], "min_clearance": 2}

    Empty ``allowed_roles`` or ``"*"`` means open by role (clearance still checked).
    """
    report = ACLFilterReport()
    for chunk in chunks:
        allowed_roles = set(chunk.get("allowed_roles") or [])
        min_clearance = int(chunk.get("min_clearance") or 0)

        role_ok = (not allowed_roles) or ("*" in allowed_roles) or bool(user_roles & allowed_roles)
        clearance_ok = user_clearance >= min_clearance

        if role_ok and clearance_ok:
            report.allowed_chunks.append(chunk)
        else:
            report.denied_count += 1
    return report
