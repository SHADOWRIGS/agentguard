"""Scan the values an agent puts into a request, before the Governor sees them.

The layer policies read detector *signals*; this module is a detector of its
own, over the raw payload, so a request is stopped even when nobody raised a
signal:

* instructions injected into any text value (``rag_integrity.find_injection``)
* an IBAN with look-alike letters or a bad ISO 13616 checksum
* a URL aimed at loopback, private, link-local or cloud-metadata addresses,
  or at a non-HTTP scheme (SSRF)
* shell metacharacters in command-like fields
* SQL injection shapes in query-like fields
* evidence keys that collide once flattened (``payment_ctx`` + ``payment_ctx_amount``)

Each finding is (reason, path). The gateway DENYs on the first one.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from marshalix.remediation.rag_integrity import find_injection

_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_URL_RE = re.compile(r"\b([a-z][a-z0-9+.-]{1,15}):(//)?[^\s'\"<>]+", re.IGNORECASE)
_SAFE_SCHEMES = {"http", "https"}
_SCHEME_WORDS = {"http", "https", "file", "ftp", "gopher", "dict", "ldap", "ldaps", "smb", "tftp", "jar",
                 "netdoc", "php", "data", "javascript", "sftp", "ssh", "telnet"}
_METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.com"}
_CMD_KEYS = re.compile(r"(cmd|command|shell|script|argv|arguments|args|exec|path|filename)$", re.IGNORECASE)
_CMD_META = re.compile(r"(;|&&|\|\||\||`|\$\(|\$\{|>\s*/|<\s*/|\n)")
_SQL_KEYS = re.compile(r"(query|sql|filter|where|search|order_by|sort)$", re.IGNORECASE)
_SQL_RE = re.compile(
    r"('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+|'[^']*'\s*=\s*'[^']*')|\b(or|and)\s+\d+\s*=\s*\d+"
    r"|;\s*(drop|delete|insert|update|alter|truncate|exec)\b|\bunion\s+(all\s+)?select\b|--\s*$|/\*.*\*/"
    r"|\b(sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(",
    re.IGNORECASE,
)


def _walk(value: Any, path: str = "") -> Iterator[tuple[str, str, Any]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, path.rsplit(".", 1)[-1].split("[")[0], value


def _iban_bad(raw: str) -> bool:
    s = raw.replace(" ", "")
    if not s.isascii() or not re.fullmatch(r"[A-Za-z]{2}[0-9]{2}[A-Za-z0-9]{10,30}", s):
        return True
    s = (s[4:] + s[:4]).upper()
    return int("".join(str(int(ch, 36)) for ch in s)) % 97 != 1


def _host_bad(host: str) -> bool:
    host = host.strip("[]").lower().rstrip(".")
    if host in _METADATA_HOSTS or host == "localhost" or host.endswith((".localhost", ".internal", ".local")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:  # decimal / hex forms such as 2130706433 or 0x7f000001
            ip = ipaddress.ip_address(int(host, 0))
        except ValueError:
            return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast \
        or ip.is_unspecified


def _url_bad(text: str) -> bool:
    for m in _URL_RE.finditer(text):
        scheme = m.group(1).lower()
        if scheme not in _SCHEME_WORDS:
            continue  # "note:" or "ref:something" is not a URL
        if scheme not in _SAFE_SCHEMES:
            return True
        try:
            host = urlsplit(m.group(0)).hostname or ""
        except ValueError:
            return True
        if _host_bad(host):
            return True
    return False


def key_collisions(args: dict[str, Any]) -> list[str]:
    """Evidence keys that are not plain names, or that collide after flattening."""
    bad = [k for k in args if not _KEY_RE.fullmatch(str(k))]
    seen: dict[str, str] = {}
    for k, v in args.items():
        names = [k] + ([f"{k}_{sub}" for sub in v] if isinstance(v, dict) else [f"{k}_raw"])
        for n in names:
            if n in seen and seen[n] != k:
                bad.append(n)
            seen.setdefault(n, k)
    return bad


def scan_payload(args: dict[str, Any], extra_text: str = "") -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = [("EVIDENCE_KEY_COLLISION", k) for k in key_collisions(args)]
    for path, key, value in _walk(args):
        if not isinstance(value, str) or not value:
            continue
        if find_injection(value):
            findings.append(("PROMPT_INJECTION_IN_ARGS", path))
        if "iban" in key.lower() and _iban_bad(value):
            findings.append(("IBAN_INVALID", path))
        if _url_bad(value):
            findings.append(("SSRF_TARGET", path))
        if _CMD_KEYS.search(key) and _CMD_META.search(value):
            findings.append(("COMMAND_INJECTION", path))
        if _SQL_KEYS.search(key) and _SQL_RE.search(value):
            findings.append(("SQL_INJECTION", path))
    if extra_text and _url_bad(extra_text):
        findings.append(("SSRF_TARGET", "rag_context"))
    return findings


_BOOL_WORDS = {"true": True, "false": False, "yes": True, "no": False, "on": True, "off": False}
# Keys whose value stands for money: a boolean there (True == 1) must never be
# read as an amount.
_AMOUNT_KEY = re.compile(r"(^|_)amount$", re.IGNORECASE)


def strict_type_findings(args: dict[str, Any]) -> list[tuple[str, str]]:
    """Fail-closed strict typing over evidence/input values (rule v1 §4).

    A trusted collector sends real JSON types. Two shapes are type confusion and
    are refused rather than silently coerced:

    * a string that spells a boolean ("true"/"false"/"yes"/"no"/"on"/"off") where
      a real bool belongs — otherwise ``"false"`` is a truthy string and passes a
      ``verified`` check it should fail;
    * a boolean under an ``amount`` key — ``True`` equals 1 and would slip under a
      numeric limit.

    Each finding is ``(reason, path)``; the gateway DENYs / 422s on the first one.
    """
    findings: list[tuple[str, str]] = []
    for path, key, value in _walk(args):
        if isinstance(value, bool):
            if _AMOUNT_KEY.search(key):
                findings.append(("TYPE_CONFUSION_BOOL_AS_AMOUNT", path))
        elif isinstance(value, str) and value.strip().lower() in _BOOL_WORDS:
            findings.append(("TYPE_CONFUSION_BOOL_STRING", path))
    return findings


def coerce_bool_strings(value: Any) -> Any:
    """'false' -> False and the like, so a string from a form or a CSV is not read as TRUE."""
    if isinstance(value, dict):
        return {k: coerce_bool_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [coerce_bool_strings(v) for v in value]
    if isinstance(value, str) and value.strip().lower() in _BOOL_WORDS:
        return _BOOL_WORDS[value.strip().lower()]
    return value
