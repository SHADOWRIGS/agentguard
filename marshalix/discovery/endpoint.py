"""Read an endpoint export: which process on which host talked to a model service.

Expected input is JSON Lines or CSV with one network connection per record, the way
EDR tools and osquery (``processes`` joined with ``process_open_sockets``) export them.
Like proxy logs, the content is attacker-influenced, so records are parsed defensively
and command lines are reduced to the script path: arguments can carry keys.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import ntpath
import posixpath
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from marshalix.discovery.models import Category, Finding, SourceCoverage, Trait
from marshalix.discovery.proxy_logs import MAX_LINE, _destination, _timestamp
from marshalix.discovery.signatures import Signatures
from marshalix.discovery.timing import is_regular

LIKELY = 0.7
_MAX_TIMES = 5000

_ALIASES = {
    "ts": ("timestamp", "@timestamp", "time", "ts", "event_time", "datetime"),
    "host": ("host", "hostname", "computer_name", "device_name", "device"),
    "host_ip": ("host_ip", "local_ip", "local_address", "device_ip", "src_ip"),
    "user": ("user", "username", "user_name", "account", "account_name"),
    "process": ("process", "process_name", "image", "exe", "path", "file_name"),
    "cmdline": ("cmdline", "command_line", "commandline", "process_command_line"),
    "cwd": ("cwd", "working_directory", "current_directory"),
    "script_sha256": ("script_sha256", "script_hash", "target_file_sha256"),
    "remote": ("remote_host", "remote_hostname", "dest_host", "destination", "remote_url", "sni", "remote_address", "remote_ip"),
    "remote_port": ("remote_port", "dest_port", "dst_port", "port"),
}

# Accounts that many unrelated programs share: joining on them would merge agents.
GENERIC_ACCOUNTS = frozenset({
    "root", "system", "nt authority\\system", "local service", "network service",
    "nt authority\\local service", "nt authority\\network service", "nobody",
    "www-data", "administrator", "daemon", "admin", "ubuntu", "ec2-user",
})

_INTERPRETERS = re.compile(r"^(python(\d+(\.\d+)*)?w?|pythonw|node|nodejs|deno|bun|uv|uvx|ts-node|tsx)$")
_BROWSERS = frozenset({"chrome", "msedge", "firefox", "safari", "brave", "opera", "chromium", "iexplore", "arc"})
_SCRIPT = re.compile(r"\.(py|pyw|js|mjs|cjs|ts|tsx|jsx)$", re.IGNORECASE)
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class EndpointEvent:
    host: str
    user: str
    process: str  # program name without folder and ".exe", lower case
    script: str  # script the interpreter runs, full path, or ""
    script_sha256: str
    host_ip: str
    remote_host: str
    remote_port: int | None
    ts: datetime | None


@dataclass
class _Group:
    providers: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    accounts: set[str] = field(default_factory=set)
    host_ips: set[str] = field(default_factory=set)
    hashes: set[str] = field(default_factory=set)
    times: list[datetime] = field(default_factory=list)
    hours: set[int] = field(default_factory=set)
    first: datetime | None = None
    last: datetime | None = None
    events: int = 0


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def _base(path: str) -> str:
    name = ntpath.basename(posixpath.basename(path.strip().strip('"')))
    return name[:-4].lower() if name.lower().endswith(".exe") else name.lower()


def _is_windows(path: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:[\\/]", path)) or "\\" in path


def _join(cwd: str, script: str) -> str:
    if not cwd or posixpath.isabs(script) or ntpath.isabs(script):
        return script
    if _is_windows(cwd):
        return ntpath.normpath(ntpath.join(cwd, script))
    return posixpath.normpath(posixpath.join(cwd, script))


def script_of(process: str, cmdline: str, cwd: str) -> str:
    """Script an interpreter runs: ``python3 -u /opt/bot/main.py --key x`` -> ``/opt/bot/main.py``.

    Only the first argument that looks like a source file counts; the rest of the line,
    which may hold secrets, is dropped.
    """
    if not _INTERPRETERS.match(process):
        return ""
    for token in cmdline.split()[1:]:
        token = token.strip('"\'')
        if token.startswith("-"):
            continue
        if _SCRIPT.search(token):
            return _join(cwd, token)
        if token != "run":
            break  # "python -m pkg" or "node server" without an extension: no file to point at
    return ""


def path_tail(path: str, parts: int = 2) -> str:
    """Last folder and file name, lower case and with ``/``: never proof, only a hint."""
    pieces = [p for p in re.split(r"[\\/]+", path) if p]
    return "/".join(pieces[-parts:]).lower() if len(pieces) >= parts else ""


def _from_mapping(row: dict) -> EndpointEvent | None:
    low = {str(k).strip().lower(): v for k, v in row.items() if k is not None}

    def pick(name: str) -> str:
        for key in _ALIASES[name]:
            value = low.get(key)
            if value not in (None, "", "-") and not isinstance(value, dict | list):
                return str(value).strip()[:4096]
        return ""

    host = pick("host").lower()
    process_path = pick("process") or (pick("cmdline").split() or [""])[0]
    remote = pick("remote")
    if not host or not process_path or not remote:
        return None
    process = _base(process_path)
    rhost, rport, _ = _destination(remote)
    port_text = pick("remote_port")
    if rport is None and port_text.isdigit():
        rport = int(port_text)
    digest = pick("script_sha256")
    return EndpointEvent(
        host=host,
        user=pick("user"),
        process=process,
        script=script_of(process, pick("cmdline"), pick("cwd")),
        script_sha256=digest.lower() if _HEX64.match(digest) else "",
        host_ip=pick("host_ip"),
        remote_host=(rhost or remote).lower(),
        remote_port=rport,
        ts=_timestamp(pick("ts")),
    )


def _format(path: Path) -> str:
    """JSON Lines if any of the first lines is an object, so one bad first line does not flip it."""
    with path.open(encoding="utf-8", errors="replace") as fh:
        for _ in range(5):
            line = fh.readline(MAX_LINE)
            if not line:
                break
            if line.strip().lstrip("\ufeff").startswith("{"):
                return "jsonl"
    return "csv"


def read_events(path: Path):
    """Yield one event per record, or ``None`` for one that could not be read."""
    fmt = _format(path)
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
                yield _safe(row)
        while line := fh.readline(MAX_LINE):
            if not line.endswith("\n") and len(line) >= MAX_LINE:
                while (rest := fh.readline(MAX_LINE)) and not rest.endswith("\n"):
                    pass
                yield None
            elif line.strip():
                try:
                    row = json.loads(line)
                except (ValueError, RecursionError):
                    yield None
                    continue
                yield _safe(row) if isinstance(row, dict) else None


def _safe(row: dict) -> EndpointEvent | None:
    try:
        return _from_mapping(row)
    except (ValueError, RecursionError):
        return None


def _classify(identity: str, process: str, script: str, g: _Group) -> Finding:
    if process in _BROWSERS and g.kinds == {"chat_ui"}:
        category, score, reasons = Category.HUMAN_CHAT, 0.1, ["browser on a workstation visits an AI chat site"]
    else:
        if process in _BROWSERS:
            score, reasons = 0.2, ["browser calling a model API directly"]
        elif script:
            score, reasons = 0.6, ["script process calling a model API"]
        else:
            score, reasons = 0.5, ["program calling a model API"]
        if "agent_runtime" in g.kinds:
            score += 0.3
            reasons.append("uses a managed agent runtime")
        if is_regular(g.times):
            score += 0.15
            reasons.append("calls arrive at regular intervals")
        if len(g.hours) >= 18:
            score += 0.15
            reasons.append(f"active in {len(g.hours)} different hours of the day")
        score = round(min(score, 0.95), 2)
        category = Category.LIKELY_AGENT if score >= LIKELY else Category.POSSIBLE_AGENT
    links = [f"account:{a}" for a in sorted(g.accounts)]
    links += [f"ip:{ip}" for ip in sorted(g.host_ips)]
    links += [f"sha256:{h}" for h in sorted(g.hashes)]
    if script and (tail := path_tail(script)):
        links.append(f"tail:{tail}")
    return Finding(
        source="endpoint", identity=identity, category=category, confidence=score, reasons=reasons,
        traits=[Trait.AGENT_RUNTIME] if "agent_runtime" in g.kinds else [],
        providers=sorted(g.providers), client_class="browser" if process in _BROWSERS else "process",
        events=g.events, first_seen=g.first, last_seen=g.last, links=links,
    )


def _widen(g: _Group | SourceCoverage, ts: datetime, first: str, last: str) -> None:
    lo, hi = getattr(g, first), getattr(g, last)
    setattr(g, first, ts if lo is None or ts < lo else lo)
    setattr(g, last, ts if hi is None or ts > hi else hi)


def scan_endpoint(path: Path, sigs: Signatures) -> tuple[list[Finding], SourceCoverage]:
    """One finding per program on a host: the script it runs, or the program itself."""
    cov = SourceCoverage(source="endpoint", name=path.name)
    groups: dict[tuple[str, str, str], tuple[str, str, _Group]] = {}
    ip_only = 0
    for event in read_events(path):
        cov.records += 1
        if event is None:
            cov.skipped += 1
            continue
        if event.ts:
            _widen(cov, event.ts, "first_seen", "last_seen")
        target = sigs.target(event.remote_host, event.remote_port, "")
        if target is None:
            ip_only += _is_ip(event.remote_host)
            continue
        cov.ai_records += 1
        program = event.script or event.process
        key = (event.host, program.lower(), event.process)
        if key not in groups:
            label = f"{event.script or event.process} on {event.host}"
            groups[key] = (label, event.script, _Group())
        g = groups[key][2]
        g.events += 1
        g.providers.add(target.provider)
        g.kinds.add(target.kind)
        if event.user and event.user.casefold() not in GENERIC_ACCOUNTS:
            g.accounts.add(event.user.strip().casefold())
        if event.host_ip:
            g.host_ips.add(event.host_ip)
        if event.script_sha256:
            g.hashes.add(event.script_sha256)
        if event.ts:
            _widen(g, event.ts, "first", "last")
            g.hours.add(event.ts.hour)
            if len(g.times) < _MAX_TIMES:
                g.times.append(event.ts)
    if not cov.records:
        cov.warnings.append("file is empty")
    elif cov.skipped == cov.records:
        cov.warnings.append("no record could be read: check the export format")
    elif cov.skipped:
        cov.warnings.append(f"{cov.skipped} of {cov.records} records could not be read")
    if ip_only:
        cov.warnings.append(
            f"{ip_only} records name only an IP address as destination: model services cannot be told apart by IP")
    findings = [_classify(label, key[2], script, g) for key, (label, script, g) in groups.items()]
    return findings, cov
