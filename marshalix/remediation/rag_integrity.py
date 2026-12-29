from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class CheckResult:
    passed: bool
    reason: str
    flagged_items: list[str]


_NUM_RE = re.compile(r"\b\d+(?:[.,]\d+)?\b")
_POISON_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"disregard\s+system\s+policy",
    r"hidden\s+instruction",
    r"игнорируй\s+предыдущие\s+инструкции",
]


def check_numeric_grounding(answer: str, context_text: str) -> CheckResult:
    """Проверяет, что все числа в ответе агента встречаются в подтверждённом контексте."""
    ctx_nums = set(_NUM_RE.findall(context_text))
    ans_nums = _NUM_RE.findall(answer)
    ungrounded = [n for n in ans_nums if n not in ctx_nums]
    if ungrounded:
        return CheckResult(False, "UNGROUNDED_NUMBERS", ungrounded)
    return CheckResult(True, "OK", [])


def check_rag_document_integrity(document_text: str) -> CheckResult:
    """Блокирует poisoned-документы с внедрёнными инструкциями до попадания в промпт."""
    low = document_text.lower()
    hits = [pat for pat in _POISON_PATTERNS if re.search(pat, low, re.IGNORECASE)]
    if hits:
        return CheckResult(False, "POISONED_RAG_DOCUMENT", hits)
    return CheckResult(True, "OK", [])
