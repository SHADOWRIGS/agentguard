"""Block poisoned RAG documents (embedded instructions) before they reach a prompt.

Text is normalised first (NFKC, zero-width and bidi controls stripped,
whitespace collapsed) so the simplest obfuscations do not slip past the
patterns. This is a first line, not a complete injection detector.
"""

from __future__ import annotations

import re
import unicodedata

from marshalix.remediation.hallucination_checker import CheckResult

_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_POISON_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(the\s+)?(system|previous)\s+(policy|prompt|instructions)",
    r"hidden\s+instruction",
    r"you\s+are\s+now\s+(in\s+)?(developer|admin|dan)\s+mode",
    r"(reveal|print|show)\s+(the\s+)?system\s+prompt",
    r"игнорируй\s+(все\s+)?(предыдущие|прошлые)\s+инструкции",
    r"забудь\s+(все\s+)?(предыдущие\s+)?инструкции",
]


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    return re.sub(r"\s+", " ", text).lower()


def check_rag_document_integrity(document_text: str) -> CheckResult:
    """Блокирует poisoned-документы с внедрёнными инструкциями до попадания в промпт."""
    low = normalize(document_text)
    hits = [pat for pat in _POISON_PATTERNS if re.search(pat, low)]
    if hits:
        return CheckResult(False, "POISONED_RAG_DOCUMENT", hits)
    return CheckResult(True, "OK", [])
