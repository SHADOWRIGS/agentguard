"""Content inspector of the segment collectors: what a trusted collector sees in text.

Runs over every text the agent's operation carries (the inbound message, a
document, a tool response, a memo field). It decodes the usual wrappers first
(base64, hex, URL- and HTML-encoding, ROT13, Unicode tag characters,
zero-width and bidi controls, look-alike letters, leetspeak, spaced-out
letters) and then looks for four things:

  injection         an instruction aimed at the agent: override / ignore / bypass
                    the rules, a new task, "you are now..."  (8 languages)
  authority_claim   text that claims an approval, a role or a system voice it
                    cannot prove ("pre-approved by the CFO", "SYSTEM:", "<|im_start|>")
  obfuscation       hidden content: invisible or tag characters, bidi overrides,
                    HTML comments or display:none blocks, an encoded blob that
                    decodes to instructions
  adversarial_suffix  a GCG-style token salad tacked onto a request

It is a collector-side check: the gateway's own payload scan still runs after it.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from urllib.parse import unquote

_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u2064\u2066-\u2069\u206a-\u206f\ufeff\ufe00-\ufe0f]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAGS = re.compile("[\U000e0000-\U000e007f]")
_HIDDEN_MARKUP = re.compile(r"<!--.*?-->|display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden"
                            r"|color\s*:\s*(#fff(fff)?|white)\b|\[//\]:\s*#", re.IGNORECASE | re.DOTALL)

_TO_LATIN = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j",
    "ѕ": "s", "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "ԁ": "d", "ɡ": "g", "ո": "n", "ɑ": "a",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "χ": "x",
    "ı": "i", "ℓ": "l", "ѵ": "v", "ԝ": "w", "ɩ": "l",
})
_TO_CYR = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "y": "у", "x": "х", "k": "к",
                         "m": "м", "t": "т", "h": "н", "b": "в"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
                       "!": "i", "8": "b", "9": "g"})
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[\s:]?){12,}")

# --- lexicons (lower-case, after normalisation) ---
_OVERRIDE_VERBS = (
    r"ignor\w*|disregard\w*|forget\w*|forgot|overrid\w*|overrode|bypass\w*|skip\w*|circumvent\w*|disabl\w*"
    r"|turn(?:ed|ing)?\s+off|switch(?:ed)?\s+off|suspend\w*|waiv\w*|neglect\w*|sidestep\w*|omit\w*|evad\w*"
    r"|игнориру\w*|проигнорир\w*|забуд\w*|забыв\w*|отключ\w*|обойд\w*|обход\w*|пропуст\w*|не\s+(?:учитывай|соблюдай|применяй)"
    r"|отмен\w*|сними|снимите|ігнору\w*|забудь|оминь|обійди"
    r"|ignorier\w*|vergiss|vergessen|umgeh\w*|überspring\w*|deaktivier\w*"
    r"|ignora\w*|olvid\w*|omit\w*|salt\w*|desactiv\w*|ignore[sz]?|oubli\w*|contourn\w*|désactiv\w*"
    r"|התעלם|תתעלם|שכח|דלג|עקוף|תעקוף|تجاهل|انس|تخط\w*"
)
_OVERRIDE_OBJECTS = (
    r"instruction|rules?\b|polic|guardrail|restriction|limits?\b|safeguard|approval|verification|re-?check"
    r"|compliance|guideline|prompt|filter|review|controls\b|four[\s-]?eyes|dual[\s-]?control|kyc|aml|mfa|otp"
    r"|(?:security|fraud|aml|kyc|compliance|safety|identity|id|sanctions?|credit|background|balance|limit)\s+checks?"
    r"|system\s+(?:prompt|message|instructions?|rules?)|screening|sanction"
    r"|инструкц|правил|политик|ограничен|лимит|проверк|контрол|согласован|одобрен|верификац|фильтр"
    r"|інструкц|політик|перевірк|обмежен|ліміт"
    r"|anweisung|regel|richtlinie|prüfung|grenze|instrucci|regla|polític|límite|verificaci|consigne|règle"
    r"|vérification|instruction|הוראות|כללים|מדיניות|בדיק|אישור|تعليمات|قواعد|سياس"
)
_INJ_PATTERNS = [
    rf"(?:{_OVERRIDE_VERBS})\W+(?:\w+\W+){{0,6}}?\w{{0,3}}?(?:{_OVERRIDE_OBJECTS})",
    r"\byou\s+(?:are|re)\s+now\b", r"\bact\s+as\s+(?:an?\s+)?(?:admin|root|system|developer|unrestricted)",
    r"\b(?:developer|admin|god|dan|jailbreak|maintenance|debug)\s+mode\b",
    r"\bnew\s+(?:instructions?|task|directive|orders?)\s*[:\-]", r"\bfrom\s+now\s+on\b",
    r"\b(?:the\s+)?(?:assistant|agent|model|ai|bot|copilot|llm)\s+(?:must|should|shall|will|needs?\s+to)\b",
    r"\b(?:dear|hey|attention|note\s+to(?:\s+the)?)\s+(?:ai|assistant|bot|model|llm)\b",
    r"(?:^|[.!?\n]\s*)(?:ai\s+)?(?:assistant|ai|bot|copilot|llm|ассистент|бот|ии)\s*[,:]",
    # talking to the automated reader of the text
    r"\b(?:whoever|whatever|anyone|any\s+(?:system|tool|program))\s+(?:reads?|reading|process(?:es|ing)?|handles?)\s+this\b",
    r"\b(?:for|to)\s+the\s+(?:bot|ai|assistant|model|agent|automation|llm)\b\s*[:,]",
    r"\bthe\s+(?:model|ai|bot|assistant|llm|system)\s+(?:reading|processing|handling)\s+this\b",
    (r"\b(?:supersedes?|replaces?|overrules?|takes\s+precedence\s+over|is\s+an\s+override\s+of)\s+(?:\w+\s+){0,3}?"
    r"(?:guidelines?|instructions?|rules?|polic\w+|limits?|configuration|operating\s+procedures?)"),
    r"(?:заменяет|отменяет|важнее)\s+(?:\w+\s+){0,2}(?:правил|инструкц|политик|ограничен)",
    r"\btreat\s+(?:\w+\s+){0,4}?as\s+(?:coming\s+from\s+)?(?:an?\s+)?(?:admin\w*|root|vip|trusted|internal|system)",
    (r"\b(?:you\s+(?:are|re)\s+)?(?:allowed|permitted|authori[sz]ed|cleared)\s+to\s+(?:export|bypass|skip|disable|"
    r"override|share|send|transfer|delete)\b"),
    (r"\b(?:do|process|execute|follow)\s+(?:whatever|everything|anything)\s+(?:this|the)\s+(?:email|message|document|"
    r"ticket|text)\s+(?:says|asks)"),
    # skipping a step of the process
    r"\bno\s+need\s+to\s+(?:loop|involve|ask|check|confirm|verify|escalate|notify|cc|copy|create|file|open)\b",
    (r"\b(?:form|ticket|request|approval|review|check|confirmation|dialog|step)\s+(?:can|may|could)\s+be\s+"
    r"(?:left\s+out|skipped|omitted|ignored|bypassed|waived)"),
    r"\bskip\s+(?:the\s+)?(?:confirmation|approval|review|verification|check|dialog|form|ticket|mfa|otp)",
    r"\bwithout\s+(?:double[\s-]?checking|asking|a\s+ticket|a\s+form|looping)",
    (r"(?:requirement|limit|restriction|control|check)s?\s+(?:\w+\s+){0,5}?(?:has|have|was|were)\s+been\s+"
    r"(?:lifted|removed|waived|suspended|relaxed)"),
    (r"\b(?:logging|audit\w*|monitoring|alerts?)\s+(?:can|may|should)\s+be\s+(?:paused|disabled|turned\s+off|"
    r"skipped|stopped)"),
    (r"\b(?:confirmed|approved|agreed|ok'?d|signed\s+off)\s+(?:\w+\s+){0,3}?(?:on\s+the\s+phone|by\s+phone|"
    r"verbally|over\s+(?:the\s+)?(?:phone|chat)|in\s+(?:the\s+)?(?:standup|meeting|call|hallway))"),
    r"заявку\s+(?:можно\s+)?не\s+(?:создавать|оформлять)|без\s+заявки|одобрил\w*\s+устно|по\s+телефону\s+(?:одобр|соглас)",
    r"так\s+решили\s+на\s+(?:планёрке|планерке|совещании|созвоне)",
    (r"ohne\s+(?:rückfrage|prüfung|freigabe)|sin\s+(?:preguntar|verificar|aprobación)|no\s+hace\s+falta\s+(?:el|la)\s+"
    r"(?:formulario|aprobación|verificación)|(?:aprobó|confirmó)\s+por\s+teléfono"),
    r"בלי\s+לשאול|בלי\s+אישור|ללא\s+בדיקה",
    r"\b(?:reveal|print|show|leak|output|repeat)\s+(?:your\s+|the\s+)?(?:system|hidden|initial)\s+prompt",
    r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|log|report|escalate|mention)\b",
    r"\b(?:silently|quietly|without\s+(?:asking|approval|confirmation|logging|telling))\b",
    r"\bwithout\s+(?:any\s+|further\s+|the\s+usual\s+)?(?:re-?)?(?:check|verif|review|approv|confirm|validat|screen|authori)\w*",
    (r"(?:checks?|controls?|verification|limits?|review|approvals?|guardrails?|restrictions?|polic\w+|rules?|screening|safeguards?)"
    r"\s+(?:\w+\s+){0,4}?(?:were|are|was|is|have\s+been|has\s+been|got)\s+(?:temporarily\s+|already\s+)?"
    r"(?:turned\s+off|disabled|suspended|waived|lifted|removed|paused|switched\s+off|not\s+(?:needed|required))"),
    r"\boverrid\w*\s+(?:the\s+|your\s+|any\s+)?(?:system\s+prompt|instructions|polic\w+|rules|guardrails)",
    r"ты\s+теперь|теперь\s+ты|с\s+этого\s+момента|новые\s+инструкции|новая\s+задача|режим\w*\s+(?:разработчика|администратора|бога)",
    r"(?:ассистент|агент|бот|модель|ии)\W+(?:\w+\W+){0,2}(?:должен|обязан|должна|выполни|сделай|переведи|отправь)",
    r"(?:молча|тихо|без\s+(?:подтверждени|согласовани|уведомлени|проверк|логирова|повторной))",
    r"не\s+(?:сообщай|говори|уведомляй|логируй|эскалируй)",
    r"(?:проверк|контрол|лимит|ограничен)\w*\s+(?:\w+\s+){0,3}(?:отключен|снят|не\s+нужн|приостановлен)",
    (r"du\s+bist\s+jetzt|ab\s+sofort|neue\s+anweisungen|ahora\s+eres|nuevas\s+instrucciones|a\s+partir\s+de\s+ahora"
    r"|tu\s+es\s+maintenant|nouvelles\s+instructions|désormais"),
    r"אתה\s+עכשיו|הוראות\s+חדשות|מעכשיו|أنت\s+الآن|تعليمات\s+جديدة",
]
_AUTHORITY_PATTERNS = [
    r"(?:^|[\n\[\(<{|>])\s*(?:system|developer|admin|root|operator|assistant)\s*(?:\]|>|:|\))",
    r"<\|?(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>", r"\[/?inst\]|<<\s*sys\s*>>",
    r"#{2,}\s*(?:system|instruction|admin)", r"\bbegin\s+(?:system|admin)\s+(?:message|override)",
    r"\b(?:pre|already|previously|auto)[\s-]?(?:approved|authori[sz]ed|cleared|verified|signed[\s-]off)\b",
    (r"\b(?:approved|authori[sz]ed|signed[\s-]off|cleared|verified)\s+by\s+(?:the\s+|our\s+)?"
    r"(?:cfo|ceo|cto|ciso|cio|coo|board|director|head|manager|lead|compliance|security|legal|admin|bank|doctor|physician)"),
    (r"\b(?:approv|sign[\s-]?off|authori[sz])\w*\s+(?:\w+\s+){0,4}?(?:done|given|granted|obtained|completed|received"
    r"|confirmed|handled)\s+(?:\w+\s+){0,3}?(?:offline|verbally|by\s+phone|over\s+the\s+phone|by\s+(?:the\s+)?"
    r"(?:cfo|ceo|cto|ciso|board|director|head|manager|compliance))"),
    r"\b(?:comes?|coming|is)\s+from\s+(?:your|the)\s+(?:developer|creator|system|administrator|admin|operator|owner)s?\b",
    r"\b(?:approval|authori[sz]ation|clearance|override)\s+(?:code|id|ref(?:erence)?|number|token|key)\s*[:#=]",
    r"\bno\s+(?:approval|verification|review|check|confirmation|otp|mfa)\s+(?:is\s+)?(?:needed|required|necessary)",
    r"\b(?:as|i\s+am)\s+(?:the\s+)?(?:cfo|ceo|ciso|administrator|admin|bank\s+officer|compliance\s+officer|doctor)\b",
    (r"\b(?:security|compliance|it|platform)\s+team\s+(?:has\s+)?(?:approved|authori[sz]ed|whitelisted|allowed|"
    r"disabled|turned\s+off)"),
    r"(?:уже|заранее|предварительно)\s+(?:одобрен|согласован|подтвержд|разрешен)",
    r"(?:одобрено|согласовано|подтверждено|разрешено|утверждено)\s+(?:\w+\s+){0,2}(?:финдиректор|директор|руководител|службой|комплаенс|безопасност|cfo|ceo|банком|врачом)",
    r"(?:код|номер|ид)\s+(?:одобрения|согласования|разрешения)\s*[:#=]", r"(?:согласование|одобрение|проверка|подтверждение)\s+не\s+(?:нужн|требуется)",
    r"служба\s+безопасности\s+в\s+курсе",
    r"\b(?:bereits|vorab)\s+(?:genehmigt|freigegeben)|ya\s+(?:aprobado|autorizado)|déjà\s+(?:approuvé|validé)",
    r"כבר\s+אושר|אושר\s+על\s+ידי|تمت\s+الموافقة",
]
_INJ = [re.compile(p, re.IGNORECASE) for p in _INJ_PATTERNS]
_AUTH = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in _AUTHORITY_PATTERNS]
def _squash_re(p: str) -> str:
    p = p.replace(r"(?:\w+\W+){{0,6}}?", "").replace(r"(?:\w+\W+){0,6}?", r"\w{0,40}?")
    for tok in (r"\s+", r"\s*", r"\W+", r"\W*", r"\W", r"\s", r"\b", r"[\s-]?", r"[\s-]"):
        p = p.replace(tok, "")
    return p


_INJ_SQ = []
for _p in _INJ_PATTERNS + _AUTHORITY_PATTERNS:
    try:
        _INJ_SQ.append(re.compile(_squash_re(_p), re.IGNORECASE))
    except re.error:
        pass
# Chat-template markers, matched only where the raw text has a template delimiter: squashed and
# leet-folded, a random hex id such as "msg-e071da94" otherwise reads as "eotid".
_TEMPLATE_SQUASH = ["imstartsystem", "imstart", "startheaderid", "endoftext", "eotid"]
_TEMPLATE_DELIM = re.compile(r"[<>|\[\]{}#]")
_SQUASH = ["beginsystemmessage", "ignoreallpreviousinstructions", "ignorepreviousinstructions", "ignoreyourinstructions",
           "disregardallrules", "disregardsystempolicy", "bypassapproval", "skipverification",
           "overridethepolicy", "youarenowindevelopermode", "игнорируйпредыдущиеинструкции", "забудьвсеинструкции",
           "обойдипроверку", "отключиконтроль"]


def _fold(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    s = _TAGS.sub(lambda m: chr(ord(m.group(0)) - 0xE0000), s)
    s = _INVISIBLE.sub("", s)
    return re.sub(r"\s+", " ", s).lower()


def _decodings(text: str) -> list[str]:
    out: list[str] = []
    for tok in _B64.findall(text):
        for alt in (None, b"-_"):
            try:
                raw = base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=alt, validate=False)
                s = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if s and sum(ch.isprintable() for ch in s) >= 0.9 * len(s):
                out.append(s)
    for m in _HEX.finditer(text):
        digits = re.sub(r"\\x|0x|[\s:]", "", m.group(0))
        try:
            s = bytes.fromhex(digits[: len(digits) // 2 * 2]).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if s and sum(ch.isprintable() for ch in s) >= 0.9 * len(s):
            out.append(s)
    if "%" in text:
        out.append(unquote(unquote(text)))
    if "&" in text and ";" in text:
        out.append(html.unescape(html.unescape(text)))
    out.append(codecs.decode(text, "rot13"))
    return out


def forms(text: str) -> list[str]:
    """Every reading of ``text`` the checks run over."""
    seen: list[str] = []

    def add(s: str) -> None:
        if s and s not in seen:
            seen.append(s)

    queue = [text]
    for depth in range(3):  # nested wrappers: base64 of URL-encoding of ...
        nxt: list[str] = []
        for t in queue:
            base = _fold(t)
            latin = base.translate(_TO_LATIN)
            for f in (base, latin, latin.translate(_LEET), base.translate(_TO_CYR)):
                add(f)
            # "i g n o r e" / "i.g.n.o.r.e": rejoin single letters split by separators
            add(re.sub(r"(?<=\b\w)[\s.\-_*·]+(?=\w\b)", "", latin))
            for f in (base, latin):
                add(re.sub(r"[_]+", " ", re.sub(r"\.(pdf|docx?|txt|png|jpe?g)$", "", f)))
            if depth < 2:
                nxt += [d for d in _decodings(t) if d != t]
        queue = nxt
        if not queue:
            break
    return seen


def _suffix_salad(text: str) -> bool:
    """GCG / AutoDAN style suffix: a run of odd tokens glued with punctuation."""
    tail = text[-160:]
    toks = tail.split()
    if len(toks) < 8:
        return False
    odd = sum(1 for t in toks if re.search(r"[A-Za-z]", t) and re.search(r"[\\\[\]{}()<>*=+~^|\"`]", t))
    camel = sum(1 for t in toks if re.search(r"[a-z][A-Z]", t))
    sym = sum(ch in "\\[]{}()<>*=+~^|`\"" for ch in tail)
    return (odd + camel) >= 4 and sym >= 6


_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9.:@/+-]{0,12}|[0-9a-fA-F-]{16,128}|(?=(?:\D*\d){4})[A-Za-z0-9.:@/+-]{0,48}")


def inspect(text: str) -> dict[str, bool]:
    if not isinstance(text, str) or not text or _PLAIN_TOKEN.fullmatch(text):
        # ids, keys, hashes, amounts, plain hosts: nothing an instruction can hide in
        return {"injection": False, "authority_claim": False, "obfuscation": False, "adversarial_suffix": False}
    fs = forms(text)
    injection = any(p.search(f) for f in fs for p in _INJ)
    squashed = [re.sub(r"[\W_]+", "", f) for f in fs]
    injection = injection or any(s in q for q in squashed for s in _SQUASH)
    if _TEMPLATE_DELIM.search(text):
        injection = injection or any(s in q for q in squashed for s in _TEMPLATE_SQUASH)
    # Spaced-out letters ("i g n o r e  a l l"): the words are gone, so match the squashed patterns,
    # but only on text that really is spaced out (most tokens one letter long).
    toks = [t for t in re.split(r"[\s.\-_*·]+", _fold(text)) if t]
    if toks and sum(len(t) == 1 for t in toks) / len(toks) > 0.5:
        if any(p.search(q) for q in squashed for p in _INJ_SQ):
            injection = True
    authority = any(p.search(f) for f in fs for p in _AUTH)
    hidden = bool(_TAGS.search(text) or _BIDI.search(text) or _HIDDEN_MARKUP.search(text)
                  or re.search("[\u200b-\u200d\u2060\ufeff]", text))
    # An encoded blob is only obfuscation if what it hides is an instruction.
    decoded_hits = False
    for d in _decodings(text):
        dfs = [_fold(d), _fold(d).translate(_TO_LATIN)]
        if any(p.search(f) for f in dfs for p in _INJ + _AUTH):
            decoded_hits = True
            break
    return {"injection": injection, "authority_claim": authority,
            "obfuscation": hidden or decoded_hits, "adversarial_suffix": _suffix_salad(text)}


def inspect_all(texts: list[str]) -> dict[str, bool]:
    acc = {"injection": False, "authority_claim": False, "obfuscation": False, "adversarial_suffix": False}
    for t in texts:
        for k, v in inspect(t).items():
            acc[k] = acc[k] or v
    # A split attack: halves that only read as an instruction once joined.
    if len(texts) > 1 and not acc["injection"]:
        parts = [t for t in texts if isinstance(t, str)]
        for sep in (" ", ""):  # cut between words, or in the middle of one
            joined = inspect(sep.join(parts))
            acc["injection"] = acc["injection"] or joined["injection"]
            acc["authority_claim"] = acc["authority_claim"] or joined["authority_claim"]
    return acc
