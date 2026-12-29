"""Grounding check: every number in an agent's answer must appear in the bank's context."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class CheckResult:
    passed: bool
    reason: str
    flagged_items: list[str] = field(default_factory=list)


_NUM_RE = re.compile(r"\b\d+(?:[.,]\d+)?\b")


def _norm(n: str) -> str:
    return n.replace(",", ".")


def check_numeric_grounding(answer: str, context_text: str) -> CheckResult:
    """Проверяет, что все числа в ответе агента встречаются в подтверждённом контексте."""
    ctx_nums = {_norm(n) for n in _NUM_RE.findall(context_text)}
    ungrounded = [n for n in _NUM_RE.findall(answer) if _norm(n) not in ctx_nums]
    if ungrounded:
        return CheckResult(False, "UNGROUNDED_NUMBERS", ungrounded)
    return CheckResult(True, "OK", [])
