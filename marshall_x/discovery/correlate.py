"""Correlate findings from code, network and endpoints into one identity per agent.

Findings are joined only on proof that both describe the same thing:

* ``registry`` — one registry entry lists both identities;
* ``account`` — the same account in two exports (case does not matter);
* ``app`` — the same AI app in two SaaS exports;
* ``sha256`` — the script a process runs has the same hash as a file in the exported code;
* ``ip`` — a host had that IP address while the proxy saw it call a model service.

A link that would join two different findings from one source that sees single programs
(the endpoint export or the code) is ambiguous, for example two scripts run under one
service account. It is not used to join: a wrong join hides an agent. It is reported as a
candidate, as is a matching path ending (``tail``), which is a name, not proof.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from marshall_x.discovery.models import CandidateLink, Finding

PROOF = ("registry", "account", "app", "sha256", "ip")
# Sources where one finding is one program: two of them sharing a link are two programs.
SINGLE = frozenset({"endpoint", "code"})

# How far apart two sightings of one IP may be: about one short DHCP lease.
IP_WINDOW = timedelta(hours=1)

_WHY = {
    "registry": "listed together in the registry",
    "account": "same account",
    "app": "same app",
    "sha256": "running script has the same SHA-256 as a file in the code",
    "ip": "host had this IP while it called the model",
}


@dataclass
class Correlation:
    groups: dict[int, list[int]]  # group id (smallest index) -> indexes into the findings list
    linked_by: dict[int, list[str]]  # group id (smallest index) -> why it was joined
    candidates: list[CandidateLink]


class _Union:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return False
        self.parent[max(ra, rb)] = min(ra, rb)
        return True


def keys_of(f: Finding) -> set[tuple[str, str]]:
    """Every link of a finding as ``(kind, value)``, including the ones its identity implies."""
    keys = set()
    for link in f.links:
        kind, _, value = link.partition(":")
        if value:
            keys.add((kind, value))
    if f.registered_name:
        keys.add(("registry", f.registered_name))
    return keys


def _overlap(a: Finding, b: Finding) -> bool:
    if not (a.first_seen and a.last_seen and b.first_seen and b.last_seen):
        return False
    return a.first_seen - IP_WINDOW <= b.last_seen and b.first_seen - IP_WINDOW <= a.last_seen


def _label(f: Finding) -> str:
    return f"{f.source}: {f.identity}"


def correlate(findings: list[Finding], skip: set[int] | None = None) -> Correlation:
    skip = skip or set()
    by_key: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        if i not in skip:
            for key in keys_of(f):
                by_key[key].append(i)

    union = _Union(len(findings))
    reasons: dict[tuple[int, int], set[str]] = defaultdict(set)
    maybe: dict[tuple[int, int], set[str]] = defaultdict(set)

    def join(a: int, b: int, why: str) -> None:
        union.union(a, b)
        reasons[min(a, b), max(a, b)].add(why)

    def hint(a: int, b: int, why: str) -> None:
        if findings[a].source != findings[b].source or findings[a].source not in SINGLE:
            maybe[min(a, b), max(a, b)].add(why)

    for (kind, value), members in sorted(by_key.items()):
        if len(members) < 2:
            continue
        if kind not in PROOF:
            for n, a in enumerate(members):
                for b in members[n + 1:]:
                    hint(a, b, f"same path ending {value}")
            continue
        per_source: dict[str, list[int]] = defaultdict(list)
        for i in members:
            per_source[findings[i].source].append(i)
        ambiguous = kind != "registry" and any(
            len(ids) > 1 for src, ids in per_source.items() if src in SINGLE)
        if ambiguous:
            # Join what is not in doubt (proxy findings of one account), offer the rest.
            for src, ids in per_source.items():
                if src not in SINGLE:
                    for b in ids[1:]:
                        join(ids[0], b, _WHY[kind])
            for n, a in enumerate(members):
                for b in members[n + 1:]:
                    hint(a, b, f"{_WHY[kind]}, but it is shared by more than one program")
            continue
        for n, a in enumerate(members):
            for b in members[n + 1:]:
                timed = "endpoint" in {findings[a].source, findings[b].source}
                if kind == "ip" and timed and not _overlap(findings[a], findings[b]):
                    hint(a, b, "same IP address, but not seen at the same time")
                else:
                    join(a, b, _WHY[kind])

    grouped: dict[int, list[int]] = defaultdict(list)
    for i in range(len(findings)):
        if i not in skip:
            grouped[union.find(i)].append(i)

    linked_by: dict[int, list[str]] = defaultdict(list)
    for (a, b), whys in sorted(reasons.items()):
        root = union.find(a)
        fa, fb = findings[a], findings[b]
        if fa.source == fb.source and fa.identity == fb.identity:
            continue  # one account seen by two clients: nothing for a reviewer to check
        for why in sorted(whys):
            linked_by[root].append(f"{_label(fa)} = {_label(fb)}: {why}")

    candidates = [
        CandidateLink(a=_label(findings[a]), b=_label(findings[b]), reason="; ".join(sorted(whys)))
        for (a, b), whys in sorted(maybe.items())
        if union.find(a) != union.find(b)
    ]
    return Correlation(groups=dict(grouped), linked_by=dict(linked_by), candidates=candidates)
