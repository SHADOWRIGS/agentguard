"""Find agent frameworks and MCP configs in an exported source tree. Reads files, runs nothing.

Dependencies come from manifests; imports catch scripts that have no manifest at all.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from marshall_x.discovery.endpoint import path_tail
from marshall_x.discovery.models import Category, Finding, SourceCoverage, Trait
from marshall_x.discovery.signatures import Signatures, normalize_package

MAX_FILE = 1024 * 1024
MAX_LINKED_FILES = 200  # per project: enough for entry scripts, small enough for the report
_MIN_LINKED = 32  # bytes: an empty __init__.py is in every project and proves nothing
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages", "dist", "build"}
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")

# Line-anchored on purpose: a mention in a comment or a string is not an import.
_PY_IMPORT = re.compile(r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b|import[ \t]+([\w., \t]+))", re.MULTILINE)
_JS_IMPORT = re.compile(
    r"""^(?![ \t]*(?://|\*))[^\n]{0,500}?\b(?:from[ \t]*|import[ \t]+|(?:require|import)\([ \t]*)['"]([^'"\n]{1,200})['"]""",
    re.MULTILINE,
)
_SOURCES = {".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".tsx": "node", ".jsx": "node"}


def _imports(ecosystem: str, text: str) -> set[str]:
    if ecosystem == "node":
        return set(_JS_IMPORT.findall(text))
    found: set[str] = set()
    for source, plain in _PY_IMPORT.findall(text):
        names = [source] if source else [part.split()[0] for part in plain.split(",") if part.split()]
        found.update(n for n in names if not n.startswith("."))
    return found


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


@dataclass
class _Project:
    frameworks: set[str] = field(default_factory=set)
    sdks: set[str] = field(default_factory=set)
    configs: set[str] = field(default_factory=set)
    # package -> first file that imports it
    imported: dict[str, str] = field(default_factory=dict)
    # source file path (from the export root) -> SHA-256, to match a running script
    files: dict[str, str] = field(default_factory=dict)

    def finding(self, identity: str, sigs: Signatures) -> Finding | None:
        declared = self.frameworks | self.sdks
        used = {p: f for p, f in self.imported.items() if p not in declared}
        used_frameworks = {p for p in used if "framework" in _kinds(p, sigs)}
        if not (declared or self.configs or used):
            return None
        reasons = []
        if self.frameworks:
            reasons.append("declares agent framework: " + ", ".join(sorted(self.frameworks)))
        if self.configs:
            reasons.append("has agent config: " + ", ".join(sorted(self.configs)))
        if self.sdks:
            reasons.append("declares model SDK: " + ", ".join(sorted(self.sdks)))
        for label, names in (("agent framework", used_frameworks), ("model SDK", set(used) - used_frameworks)):
            if names:
                reasons.append(f"imports undeclared {label}: " + ", ".join(f"{n} ({used[n]})" for n in sorted(names)))
        frameworks = self.frameworks | used_frameworks
        links = [f"sha256:{h}" for h in sorted(set(self.files.values()))]
        links += sorted({f"tail:{t}" for path in self.files if (t := path_tail(path))})
        return Finding(
            source="code",
            identity=identity,
            category=Category.LIKELY_AGENT if frameworks or self.configs else Category.POSSIBLE_AGENT,
            confidence=0.8 if frameworks else 0.7 if self.configs else 0.4,
            reasons=reasons,
            traits=[Trait.AGENT_FRAMEWORK] if frameworks else [],
            links=links,
        )


def _kinds(package: str, sigs: Signatures) -> set[str | None]:
    return {sigs.package_kind(eco, package) for eco in ("python", "node")}


def scan_code(root: Path, sigs: Signatures) -> tuple[list[Finding], SourceCoverage]:
    """One finding per project: a folder with a manifest, or the top folder of loose agent code."""
    if not root.is_dir():
        raise NotADirectoryError(root)
    root = root.resolve()  # "." has no name of its own
    coverage = SourceCoverage(source="code", name=root.name)
    projects: dict[Path, _Project] = {}
    owner: dict[Path, Path] = {}  # folder -> project folder it belongs to
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        here = Path(folder)
        local = _Project()
        has_manifest = False
        for name in sorted(files):
            path = here / name
            is_manifest = name in {"package.json", "pyproject.toml"} or (
                name.startswith("requirements") and name.endswith(".txt"))
            ecosystem = _SOURCES.get(path.suffix.lower())
            if not (is_manifest or ecosystem or name in sigs.config_files):
                continue
            coverage.records += 1
            if path.is_symlink() or path.stat().st_size > MAX_FILE:
                coverage.skipped += 1
                continue
            if name in sigs.config_files:
                local.configs.add(name)
                continue
            try:
                raw = path.read_bytes()
                text = raw.decode("utf-8", errors="replace")
                if not is_manifest and len(raw) >= _MIN_LINKED:
                    local.files[path.relative_to(root.parent).as_posix()] = hashlib.sha256(raw).hexdigest()
                if is_manifest:
                    has_manifest = True
                    ecosystem, names = _dependencies(name, text)
                else:
                    names = {sigs.imported_package(ecosystem, m) for m in _imports(ecosystem, text)}
            except (ValueError, OSError, RecursionError):
                coverage.skipped += 1
                continue
            for dep in names:
                kind = sigs.package_kind(ecosystem, dep)
                if kind and not is_manifest:
                    local.imported.setdefault(normalize_package(dep), path.relative_to(root).as_posix())
                elif kind:
                    (local.frameworks if kind == "framework" else local.sdks).add(normalize_package(dep))
        parent = owner.get(here.parent)
        starts_here = has_manifest or local.configs or (parent is None and local.imported)
        project = here if starts_here else parent
        if project is None:
            continue
        owner[here] = project
        target = projects.setdefault(project, _Project())
        target.frameworks |= local.frameworks
        target.sdks |= local.sdks
        target.configs |= local.configs
        for package, file in local.imported.items():
            target.imported.setdefault(package, file)
        for file, digest in local.files.items():
            if len(target.files) < MAX_LINKED_FILES:
                target.files[file] = digest
    findings = [
        f for path, project in projects.items()
        if (f := project.finding(path.relative_to(root.parent).as_posix(), sigs))
    ]
    coverage.ai_records = len(findings)
    if coverage.skipped:
        coverage.warnings.append("some files were unreadable, linked or too large and were not checked")
    if not coverage.records:
        coverage.warnings.append("no manifests or source files found, so this says nothing about agents in the code")
    return findings, coverage
