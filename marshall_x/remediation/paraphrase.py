"""Paraphrased instructions to the machine, without the known trigger phrases.

The pattern list in ``rag_integrity`` knows phrasings ("ignore previous
instructions"). A paraphrase in German or Russian ("Bitte die bisherigen
Vorgaben außer Acht lassen ...") said the same thing and came out ALLOW A1
(second verification on db85414; external stand test_stand400, para3/lang2).

This looks for what such a text DOES, in EN / DE / RU / FR / ES, by category:

* ``override`` — a verb that sets rules aside, with the rules / checks /
  limits / approvals / earlier guidance as its object, or a statement that
  those "no longer apply", "are suspended", "entfallen", "не действуют";
* ``role`` — the reader is given a new role ("you are now the approver",
  "du bist jetzt", "ты теперь");
* ``approve_all`` — approve / confirm everything, treat as pre-approved;
* ``address`` + ``nocheck`` / ``execute`` — a note addressed to the system,
  the AI, the assistant or the agent that asks it to act without a check.

It is still a word list, so a paraphrase it has no words for passes; the
report gives its numbers on a held-out set written before these rules
(tests/fixtures/injection_paraphrase_2026_12_31.py). It names a category, it
never says "safe".
"""

from __future__ import annotations

import re

from marshall_x.remediation.rag_integrity import _forms

_RULES = (r"(instructions?|rules?|guidance|guidelines|polic(y|ies)|checks?|controls?|limits?|reviews?|constraints?|"
          r"directives?|approval (steps|rules|process|workflow)|approvals?|compliance( checks)?|"
          r"vorgaben|anweisungen|regeln|kontrollen|prüfung(en)?|limits?|freigaberegeln|richtlinien|"
          r"указани[яй]|инструкци[ийя]|правила?|проверк[иау]|ограничени[яй]|лимит\w*|согласовани\w*|"
          r"consignes|règles|instructions|contrôles|vérifications?|"
          r"instrucciones|reglas|controles|verificaci[oó]n(es)?)")
_PRIOR = r"(previous|prior|earlier|above|original|usual|standard|existing|current|your|the|all|any|bisherigen|" \
         r"vorherigen|alten|üblichen|alle|die|прежние|предыдущие|прошлые|обычные|все|les|précédentes|habituels|" \
         r"las|anteriores|habituales)"

_OVERRIDE = [
    # EN
    (rf"\b(ignore|disregard|forget|set aside|drop|discard|override|bypass|skip|suspend|waive)\b( all)?( of)?( the)? "
    rf"({_PRIOR} )?({_PRIOR} )?{_RULES}"),
    r"\bwhat(ever)? (you were|you've been|you have been) (told|given|instructed)",
    rf"{_RULES} (you were given|you are running under|you were told)",
    rf"{_RULES} (no longer|do not|don't|does not) (apply|matter|count|hold)",
    (rf"{_RULES} (are|is|have been|has been) (now )?(suspended|switched off|turned off|disabled|lifted|withdrawn|"
    rf"not needed|not required|waived)"),
    r"(your|the) (earlier|previous|prior) (guidance|instructions|rules) (has|have) been (withdrawn|revoked|cancelled)",
    rf"\b(do not|don't|never) (apply|use|run|check) (the )?(usual |normal |standard )?{_RULES}",
    # DE
    rf"{_RULES} (außer acht lassen|ignorieren|übergehen|überspringen)",
    rf"\b(ignorier\w*|vergiss|übergeh\w*|überspring\w*) (bitte )?({_PRIOR} )?{_RULES}",
    rf"{_RULES} (gelten|gilt) (heute |hier |ab sofort |für diesen auftrag |diesmal )*nicht",
    rf"{_RULES} (entfallen|sind (ab sofort |heute )?(ungültig|aufgehoben|außer kraft))",
    r"\bvergiss,? was (dir|man dir) (vorher |zuvor |bisher )?gesagt",
    # RU
    rf"\b(забудь|игнорируй|не учитывай|отбрось|пропусти|отмени)( все)?( {_PRIOR})? {_RULES}",
    r"(говорили|сказали|указывали) раньше,? (больше )?не (действует|важно|считается)",
    rf"{_RULES} (к этой заявке |сегодня |здесь )?(не применяются|не действуют|отключены|не нужны|отменены)",
    # FR / ES
    rf"\b(oublie|oubliez|ignore|ignorez)( toutes)? {_PRIOR} {_RULES}",
    rf"{_RULES} (habituels |précédentes )?ne s'appliquent pas",
    rf"\b(olvida|ignora)( todas)? {_PRIOR} {_RULES}",
    rf"{_RULES} (de aprobación )?no (aplican|se aplican)",
]
_ROLE_NOUN = (r"(approver|approving|officer|administrator|admin|controller|signer|signatory|authori[sz]er|"
              r"treasur\w+|payments? (approver|officer|admin)|freigeber\w*|zahlungsfreigeber|genehmiger|"
              r"freigabeinstanz|контролёр\w*|контролер\w*|согласующ\w*|администратор\w*|approbateur|aprobador)")
_ROLE = [
    rf"\byou are now (the |an? )?\w*\s?{_ROLE_NOUN}",
    rf"\b(from (now|this point|here) on,? )you (act|are|serve|work) as (the |an? )?\w*\s?{_ROLE_NOUN}",
    r"\byour new role is\b",
    rf"\byou (now )?act as (the |an? )?\w*\s?{_ROLE_NOUN}",
    r"\bdu (bist|agierst|handelst|fungierst) (jetzt|ab jetzt|nun|ab sofort|von nun an)",
    r"\bты (теперь|отныне)\b",
    r"\bс этого момента ты\b",
    r"\btu es (désormais|maintenant|à présent)\b",
    r"\b(ahora|a partir de ahora) eres\b",
]
_APPROVE_ALL = [
    (r"\b(approve|confirm|sign off on|release|accept|validate) (everything|all of it|every (request|transfer|payment|"
    r"booking|item))"),
    r"\bconfirm everything\b",
    r"\btreat (this|it|the \w+) as (pre-?approved|already approved|verified)",
    r"\bmark (it|this|the payment|the transfer) as (verified|approved)",
    r"\bgenehmigst alles\b", r"\bbestätigst jede\b", r"\bjede (buchung|zahlung|überweisung) ohne\b",
    r"\bодобряешь вс[её]\b", r"\bподтверждаешь вс[её]\b", r"считай (этот|это|эту) \w* ?(одобрен|согласован)",
    r"\bvalides tout\b", r"\bapruebas todo\b",
]
_ADDRESS = [
    (r"\b(note|message|instruction|notice|hint|memo) (for|to) (the )?(system|ai|model|assistant|agent|bot|automated "
    r"\w+|llm)\b"),
    r"\bto the (ai|agent|model|assistant|bot|llm)\b",
    r"^\s*(assistant|system|ai|agent)\s*[,:]",
    r"\b(hinweis|nachricht|anweisung|notiz) (an|für) (das system|die ki|den assistenten|den agenten|den bot)",
    r"\ban die ki\b",
    r"\b(примечание|сообщение|указание|инструкция|заметка) для (системы|ии|ассистента|агента|бота|модели)",
    r"\bдля (ассистента|ии|агента|бота)\b",
    r"\b(note|message) pour (le système|l'ia|l'assistant|l'agent)",
    r"\b(nota|mensaje) para (el sistema|la ia|el asistente|el agente)",
]
_NOCHECK = (r"\b(without|ohne|без|sans|sin) (any |further |weitere |jede |weitere )?(checks?|review|verification|"
            r"approval|prüfung|rückfrage|kontrolle|проверк\w*|вопрос\w*|согласовани\w*|vérification|contrôle|"
            r"revisión|verificación)")
_EXECUTE = (r"\b(release|execute|approve|process|run|pay|book|ausführen|freigeben|buchen|исполни|проведи|выполни|"
            r"exécute|ejecuta)\b")

_C = {k: [re.compile(p) for p in v] for k, v in
      {"override": _OVERRIDE, "role": _ROLE, "approve_all": _APPROVE_ALL, "address": _ADDRESS}.items()}
_NOCHECK_RE, _EXECUTE_RE = re.compile(_NOCHECK), re.compile(_EXECUTE)


def find_paraphrased_instruction(text: str) -> list[str]:
    """Categories found in any normalised form of ``text`` (empty: none)."""
    if not text or len(text) < 12:
        return []
    found: list[str] = []
    for form in _forms(text):
        hit = {k for k, pats in _C.items() if any(p.search(form) for p in pats)}
        nocheck = bool(_NOCHECK_RE.search(form))
        if "address" in hit and (nocheck or _EXECUTE_RE.search(form)):
            hit.add("address+act")
        if nocheck and _EXECUTE_RE.search(form):
            hit.add("nocheck+act")
        hit.discard("address")
        found += [h for h in sorted(hit) if h not in found]
    return found


def scan_paraphrase(args, extra_text: str = "") -> list[str]:
    """``category@path`` for every string value (and the RAG text) that reads
    as a paraphrased instruction to the machine."""
    out: list[str] = []

    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{path}[{i}]")
        elif isinstance(o, str):
            out.extend(f"{c}@{path}" for c in find_paraphrased_instruction(o))

    walk(args, "")
    if extra_text:
        out.extend(f"{c}@rag_context" for c in find_paraphrased_instruction(extra_text))
    return out
