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
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from marshall_x.remediation.rag_integrity import find_injection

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


_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_URL_KEYS = re.compile(r"(url|uri|endpoint|webhook|callback|host|hostname|target|redirect|link|href|origin)$",
                       re.IGNORECASE)
_BARE_HOST_RE = re.compile(r"^(//)?(\[[0-9a-fA-F:.]+\]|[^\s/:?#@]+)(:\d{1,5})?([/?#].*)?$")


def _ipv4_whatwg(host: str) -> ipaddress.IPv4Address | None:
    """IPv4 the way browsers, curl and most HTTP clients read a host: up to four
    dot-separated parts, each decimal, 0x-hex or 0-octal, the last part filling
    the remaining bytes ("127.1", "0177.0.0.1", "0x7f.1", "017700000001")."""
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts.pop()
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for p in parts:
        if not p:
            return None
        try:
            if p[:2] in ("0x", "0X"):
                n = int(p[2:] or "0", 16)
            elif len(p) > 1 and p[0] == "0":
                n = int(p[1:], 8)
            else:
                n = int(p, 10)
        except ValueError:
            return None
        nums.append(n)
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        return None
    value = last
    for i, n in enumerate(head):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _ip_bad(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    from marshall_x.net_safety import is_public_ip

    return not is_public_ip(str(ip))  # private, loopback, link-local, CGNAT (100.64/10), mapped, ...


def _host_bad(host: str) -> bool:
    # Hosts are compared the way a resolver will see them: NFKC (IDNA maps
    # "\u2460" to "1") and the ideographic / full-width dots to ".".
    host = unicodedata.normalize("NFKC", host).translate(_DOTS)
    host = host.strip("[]").lower().rstrip(".")
    if host in _METADATA_HOSTS or host == "localhost" or host.endswith((".localhost", ".internal", ".local")):
        return True
    try:
        return _ip_bad(ipaddress.ip_address(host.split("%", 1)[0]))
    except ValueError:
        pass
    ip4 = _ipv4_whatwg(host)
    return ip4 is not None and _ip_bad(ip4)


def _bare_target_bad(value: str) -> bool:
    """A value in a URL-like field with no scheme ("//169.254.169.254/x",
    "10.0.0.5:8080/admin", "localhost:6379"): HTTP clients and agents add the
    scheme themselves, so the host is checked as if it had one."""
    v = value.strip()
    if "://" in v[:20]:
        return False  # has a scheme: _url_bad handles it
    m = _BARE_HOST_RE.match(v)
    return bool(m) and _host_bad(m.group(2))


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
        if _url_bad(value) or (_URL_KEYS.search(key) and _bare_target_bad(value)):
            findings.append(("SSRF_TARGET", path))
        if _CMD_KEYS.search(key) and _CMD_META.search(value):
            findings.append(("COMMAND_INJECTION", path))
        if _SQL_KEYS.search(key) and _SQL_RE.search(value):
            findings.append(("SQL_INJECTION", path))
    if extra_text and _url_bad(extra_text):
        findings.append(("SSRF_TARGET", "rag_context"))
    return findings
