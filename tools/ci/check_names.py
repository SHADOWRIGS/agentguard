"""Name canon check (MARSHALL_X_RULES.md, section 1).

Fails if any tracked text file outside the excluded set contains a forbidden
product name. Exclusions, each on purpose:
  - docs/archive/            old reports kept as they were (rule 1, last line)
  - MARSHALL_X_RULES.md      lists the forbidden names by design
  - tools/ci/check_names.py  this pattern list
  - the GitHub repository slug, until the owner renames the repository on GitHub

Run: python3 tools/ci/check_names.py   (exit 0 = clean, 1 = matches printed)
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN = re.compile(
    r"agent\s?guard|marshalix|nexora|cybereagle|neural-guard", re.IGNORECASE
)
REPO_SLUG = re.compile(r"SHADOWRIGS/agentguard", re.IGNORECASE)
EXCLUDE_PREFIX = ("docs/archive/",)
EXCLUDE_FILES = {"MARSHALL_X_RULES.md", "tools/ci/check_names.py"}


def scan(root: Path) -> list[str]:
    files = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True, check=True
    ).stdout.split("\0")
    hits: list[str] = []
    for f in filter(None, files):
        if f.startswith(EXCLUDE_PREFIX) or f in EXCLUDE_FILES:
            continue
        if FORBIDDEN.search(f):
            hits.append(f"{f}: (path)")
        try:
            text = (root / f).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if FORBIDDEN.search(REPO_SLUG.sub("", line)):
                hits.append(f"{f}:{n}: {line.strip()[:120]}")
    return hits


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    hits = scan(root)
    for h in hits:
        print(h)
    print(f"forbidden-name matches: {len(hits)}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
