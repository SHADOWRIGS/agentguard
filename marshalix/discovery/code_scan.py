"""Find agent frameworks and MCP configs in an exported source tree. Reads files, runs nothing."""

from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path

from marshalix.discovery.models import Category, Finding, SourceCoverage
from marshalix.discovery.signatures import Signatures

MAX_FILE = 1024 * 1024
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages", "dist", "build"}
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _req_names(specs: object) -> set[str]:
    if not isinstance(specs, list):
        return set()
    return {m.group(1) for s in specs if isinstance(s, str) and (m := _REQ_NAME.match(s))}


def _table(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _pyproject(text: str) -> set[str]:
    data = tomllib.loads(text)
    project = _table(data.get("project"))
    names = _req_names(project.get("dependencies"))
    for group in (_table(project.get("optional-dependencies")), _table(data.get("dependency-groups"))):
        for specs in group.values():
            names |= _req_names(specs)
    poetry = _table(_table(data.get("tool")).get("poetry"))
    names |= set(_table(poetry.get("dependencies")))
    for group in _table(poetry.get("group")).values():
        names |= set(_table(_table(group).get("dependencies")))
    return names


def _package_json(text: str) -> set[str]:
    data = _table(json.loads(text))
    return {n for key in ("dependencies", "devDependencies", "optionalDependencies") for n in _table(data.get(key))}


def _dependencies(name: str, text: str) -> tuple[str, set[str]]:
    if name == "package.json":
        return "node", _package_json(text)
    if name == "pyproject.toml":
        return "python", _pyproject(text)
    return "python", _req_names(text.splitlines())


def scan_code(root: Path, sigs: Signatures) -> tuple[list[Finding], SourceCoverage]:
    """One finding per directory that declares agent dependencies or an agent config."""
    if not root.is_dir():
        raise NotADirectoryError(root)
    root = root.resolve()  # "." has no name of its own
    coverage = SourceCoverage(source="code", name=root.name)
    findings: list[Finding] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        frameworks: set[str] = set()
        sdks: set[str] = set()
        configs: set[str] = set()
        for name in sorted(files):
            is_req = name.startswith("requirements") and name.endswith(".txt")
            if name not in sigs.config_files and name not in {"package.json", "pyproject.toml"} and not is_req:
                continue
            path = Path(folder, name)
            coverage.records += 1
            if path.is_symlink() or path.stat().st_size > MAX_FILE:
                coverage.skipped += 1
                continue
            if name in sigs.config_files:
                configs.add(name)
                continue
            try:
                eco, names = _dependencies(name, path.read_text(encoding="utf-8", errors="replace"))
            except (ValueError, OSError, RecursionError):
                coverage.skipped += 1
                continue
            for dep in names:
                kind = sigs.package_kind(eco, dep)
                if kind == "framework":
                    frameworks.add(dep.lower())
                elif kind == "sdk":
                    sdks.add(dep.lower())
        if not (frameworks or sdks or configs):
            continue
        coverage.ai_records += 1
        reasons = []
        if frameworks:
            reasons.append("declares agent framework: " + ", ".join(sorted(frameworks)))
        if configs:
            reasons.append("has agent config: " + ", ".join(sorted(configs)))
        if sdks:
            reasons.append("declares model SDK: " + ", ".join(sorted(sdks)))
        strong = bool(frameworks or configs)
        findings.append(Finding(
            source="code",
            identity=Path(folder).relative_to(root.parent).as_posix(),
            category=Category.LIKELY_AGENT if strong else Category.POSSIBLE_AGENT,
            confidence=0.8 if frameworks else 0.7 if configs else 0.4,
            reasons=reasons,
        ))
    if coverage.skipped:
        coverage.warnings.append("some manifests were unreadable, linked or too large and were not checked")
    if not coverage.records:
        coverage.warnings.append("no dependency manifests found, so this says nothing about agents in the code")
    return findings, coverage
