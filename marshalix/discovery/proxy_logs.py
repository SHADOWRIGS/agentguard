"""Read exported proxy logs: JSON Lines, CSV with a header, or Squid native format.

Log content is attacker-influenced (a client picks its own User-Agent), so lines
are parsed defensively: bad ones are counted and skipped, and query strings are
dropped at once because they can carry keys and personal data.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

MAX_LINE = 64 * 1024

_ALIASES = {
    "ts": ("timestamp", "@timestamp", "time", "ts", "datetime", "date"),
    "user": ("user", "username", "login", "account", "src_user"),
    "client": ("src_ip", "client_ip", "clientip", "source_ip", "c-ip", "src", "client"),
    "url": ("url", "uri", "request_url", "cs-uri"),
    "host": ("host", "hostname", "dest_host", "domain", "cs-host", "sni"),
    "port": ("port", "dest_port", "dst_port"),
    "ua": ("user_agent", "useragent", "http_user_agent", "cs-user-agent", "ua"),
}


@dataclass(frozen=True)
class LogEvent:
    identity: str
    host: str
    port: int | None = None
    path: str = ""
    user_agent: str = ""
    ts: datetime | None = None


def _timestamp(value: object) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        number = float(text)
        return datetime.fromtimestamp(number / 1000 if number > 1e11 else number, UTC)
    except (ValueError, OverflowError, OSError):
        pass
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


def _destination(url: str) -> tuple[str, int | None, str]:
    """Host, port and path of a full URL or a CONNECT ``host:port`` target."""
    parts = urlsplit(url if "://" in url else "//" + url)
    return parts.hostname or "", parts.port, parts.path


def _from_mapping(row: dict) -> LogEvent | None:
    low = {str(k).strip().lower(): v for k, v in row.items() if k is not None}

    def pick(field: str) -> str:
        for key in _ALIASES[field]:
            value = low.get(key)
            if value not in (None, "", "-") and not isinstance(value, dict | list):
                return str(value).strip()
        return ""

    host, port, path = _destination(pick("url")) if pick("url") else ("", None, "")
    host = host or _destination(pick("host"))[0]
    if port is None and pick("port").isdigit():
        port = int(pick("port"))
    identity = pick("user") or pick("client")
    if not host or not identity:
        return None
    return LogEvent(identity, host.lower(), port, path, pick("ua"), _timestamp(pick("ts")))


def _from_squid(line: str) -> LogEvent | None:
    # time elapsed client code/status bytes method URL user hierarchy/peer type
    f = line.split()
    if len(f) < 10 or "/" not in f[3]:
        return None
    host, port, path = _destination(f[6])
    if not host:
        return None
    return LogEvent(f[7] if f[7] != "-" else f[2], host.lower(), port, path, "", _timestamp(f[0]))


def detect_format(path: Path) -> str:
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in iter(lambda: fh.readline(MAX_LINE), ""):
            text = line.strip().lstrip("\ufeff")
            if text:
                break
        else:
            return "jsonl"
    if text.startswith("{"):
        return "jsonl"
    header = {c.strip().strip('"').lower() for c in text.split(",")}
    known = {a for names in _ALIASES.values() for a in names}
    return "csv" if len(header & known) >= 2 else "squid"


def read_events(path: Path) -> Iterator[LogEvent | None]:
    """Yield one event per record, or ``None`` for a record that could not be read."""
    fmt = detect_format(path)
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        if fmt == "csv":
            rows = csv.DictReader(fh)
            while True:
                try:
                    row = next(rows)
                except StopIteration:
                    return
                except csv.Error:
                    yield None
                    continue
                yield _safe(_from_mapping, row)
        while line := fh.readline(MAX_LINE):
            if not line.endswith("\n") and len(line) >= MAX_LINE:
                while (rest := fh.readline(MAX_LINE)) and not rest.endswith("\n"):
                    pass
                yield None
            elif line.strip():
                yield _safe(_from_squid if fmt == "squid" else _from_json, line)


def _from_json(line: str) -> LogEvent | None:
    row = json.loads(line)
    return _from_mapping(row) if isinstance(row, dict) else None


def _safe(parse, record) -> LogEvent | None:
    try:
        return parse(record)
    except (ValueError, RecursionError):  # bad JSON, bad port or IPv6 literal, absurd nesting
        return None
