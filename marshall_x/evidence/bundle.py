"""Evidence collection, redaction, and bundle management."""

from __future__ import annotations

import copy
import unicodedata

from marshall_x.models import Case, EvidenceBundle, Fact

_DEFAULT_PII_FIELDS = {"email", "phone", "name", "full_name", "first_name", "last_name", "ssn"}

_UNTRUSTED_OPEN = "<untrusted_evidence>"
_UNTRUSTED_CLOSE = "</untrusted_evidence>"


def _is_variation_selector(ch: str) -> bool:
    """Variation selectors (incl. the supplement block) are printable combining
    marks with no legitimate use in evidence text, but they carry invisible
    'tag smuggling' payloads, so they are stripped explicitly."""
    cp = ord(ch)
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def sanitize_for_llm(value: object, max_len: int = 512) -> str:
    """Neutralize an external value before it is placed inside an LLM prompt.

    Evidence fields (user_agent, note, reason, …) are attacker-controlled.
    Defences, so a value cannot escape its wrapper, read as an instruction, or
    smuggle hidden characters past review:
    NFKC-normalize (fold fullwidth/compatibility forms to their plain form),
    drop non-printable characters (newlines/escapes used to fake prompt turns,
    zero-width/bidi/tag characters), strip variation selectors (invisible
    combining-mark smuggling that survives the printable filter), defang the
    untrusted-evidence tags so a value can't close the wrapper, and cap the
    length. The Governor never decides on this text — it decides on the typed
    fields — but the debate LLM sees it, so it is fenced here too.
    """
    text = unicodedata.normalize("NFKC", str(value))
    cleaned = "".join(
        ch for ch in text if ch.isprintable() and not _is_variation_selector(ch)
    )
    cleaned = cleaned.replace(_UNTRUSTED_CLOSE, "[/evidence]").replace(_UNTRUSTED_OPEN, "[evidence]")
    return cleaned[:max_len]


class EvidenceCollector:
    """Collects evidence from case input and external sources into a hashed bundle."""

    def collect(self, case: Case) -> EvidenceBundle:
        bundle = EvidenceBundle(case_id=case.case_id)
        inp = case.input

        if "auth_log" in inp:
            bundle.facts.append(Fact(
                type="auth_log",
                value=inp["auth_log"] if isinstance(inp["auth_log"], dict) else {"raw": inp["auth_log"]},
                provenance="case.input.auth_log",
            ))

        if "geoip" in inp:
            bundle.facts.append(Fact(
                type="geoip",
                value=inp["geoip"] if isinstance(inp["geoip"], dict) else {"raw": inp["geoip"]},
                provenance="case.input.geoip",
            ))

        if "siem_alert" in inp:
            bundle.facts.append(Fact(
                type="siem_alert",
                value=inp["siem_alert"] if isinstance(inp["siem_alert"], dict) else {"raw": inp["siem_alert"]},
                provenance="case.input.siem_alert",
            ))

        if "account_profile" in inp:
            bundle.facts.append(Fact(
                type="account_profile",
                value=inp["account_profile"] if isinstance(inp["account_profile"], dict) else {"raw": inp["account_profile"]},
                provenance="case.input.account_profile",
            ))

        from marshall_x.evidence.collector import _FORBIDDEN_INPUT_KEYS

        for key, val in inp.items():
            if key in {"auth_log", "geoip", "siem_alert", "account_profile"}:
                continue
            if key in _FORBIDDEN_INPUT_KEYS:
                # Self-asserted approval field — never trust it from case input.
                continue
            bundle.facts.append(Fact(
                type=key,
                value=val if isinstance(val, dict) else {"raw": val},
                provenance=f"case.input.{key}",
            ))

        bundle.compute_hash()
        return bundle

    def redact(
        self,
        bundle: EvidenceBundle,
        pii_fields: list[str] | None = None,
    ) -> EvidenceBundle:
        fields_to_redact = set(pii_fields) if pii_fields else _DEFAULT_PII_FIELDS
        redacted = copy.deepcopy(bundle)
        redacted.redactions = []

        for fact in redacted.facts:
            for key in list(fact.value.keys()):
                if key.lower() in fields_to_redact and fact.value[key] != "[REDACTED]":
                    redacted.redactions.append(f"{fact.id}.{key}")
                    fact.value[key] = "[REDACTED]"

        redacted.compute_hash()
        return redacted
