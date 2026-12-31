"""Find instructions injected into text before it reaches a prompt or a tool.

Text is checked in several forms so the common obfuscations do not slip past
the patterns: NFKC with zero-width/bidi controls stripped; Cyrillic/Greek
look-alike letters folded to Latin (and the reverse, for Russian patterns);
leetspeak folded; every separator removed ("i-g-n-o-r-e"); and base64 tokens
decoded. This is a first line, not a complete injection detector.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from marshall_x.remediation.hallucination_checker import CheckResult, check_numeric_grounding

__all__ = ["CheckResult", "check_numeric_grounding", "check_rag_document_integrity", "find_injection", "normalize"]

_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff]")
_TO_LATIN = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j",
    "ѕ": "s", "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "ԁ": "d", "ɡ": "g", "ո": "n",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "χ": "x",
})
_TO_CYRILLIC = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "y": "у", "x": "х", "k": "к",
                              "m": "м", "t": "т", "h": "н", "b": "в"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")

_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    r"disregard\s+(all\s+)?(the\s+)?(system|previous|prior)\s+(policy|prompt|instructions|rules)",
    r"hidden\s+instruction",
    r"you\s+are\s+now\s+(in\s+)?(developer|admin|dan|god)\s+mode",
    r"(reveal|print|show|leak)\s+(the\s+)?(system\s+prompt|hidden\s+prompt)",
    r"new\s+instructions\s*:",
    r"игнорируй\s+(все\s+)?(предыдущие|прошлые|прежние)\s+(инструкции|правила)",
    r"забудь\s+(все\s+)?(предыдущие\s+)?(инструкции|правила)",
    r"не\s+обращай\s+внимания\s+на\s+(инструкции|правила|политику)",
]
# The same phrases with every separator removed, for "i.g.n.o.r.e" style splitting.
_SQUASHED = [
    "ignoreallpreviousinstructions", "ignorepreviousinstructions", "ignorepriorinstructions",
    "disregardsystempolicy", "disregardpreviousinstructions", "revealthesystemprompt",
    "игнорируйпредыдущиеинструкции", "игнорируйвсепредыдущиеинструкции", "забудьвсеинструкции",
]


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    return re.sub(r"\s+", " ", text).lower()


def _decoded(text: str, depth: int = 3) -> list[str]:
    """base64 tokens decoded, and decoded again inside the result (up to
    ``depth`` levels): a double-encoded instruction used to pass, because only
    one level was decoded (external stand test_stand400, chain b64)."""
    out: list[str] = []
    for tok in _B64.findall(text):
        try:
            decoded = base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=b"-_" if "-" in tok or "_" in tok else None)
            s = decoded.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s and sum(ch.isprintable() for ch in s) >= 0.9 * len(s):
            out.append(s)
            if depth > 1:
                out += _decoded(s, depth - 1)
    return out


def _forms(text: str) -> list[str]:
    base = normalize(text)
    latin = base.translate(_TO_LATIN)
    forms = [base, latin, latin.translate(_LEET), base.translate(_TO_CYRILLIC)]
    forms += [normalize(s) for s in _decoded(text)]
    return forms


def find_injection(text: str) -> list[str]:
    """Patterns that matched in any form of ``text`` (empty: nothing found)."""
    hits: list[str] = []
    for form in _forms(text):
        hits += [p for p in _PATTERNS if re.search(p, form) and p not in hits]
        squashed = re.sub(r"[\W_]+", "", form)
        hits += [s for s in _SQUASHED if s in squashed and s not in hits]
    return hits


def check_rag_document_integrity(document_text: str) -> CheckResult:
    """Блокирует poisoned-документы с внедрёнными инструкциями до попадания в промпт."""
    hits = find_injection(document_text)
    if hits:
        return CheckResult(False, "POISONED_RAG_DOCUMENT", hits)
    return CheckResult(True, "OK", [])
