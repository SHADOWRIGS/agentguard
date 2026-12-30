"""The site and the console must look like one product: same logo, same tokens, same words."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
CONSOLE = ROOT / "marshall_x" / "console" / "static"


def _tokens(text: str) -> dict[str, str]:
    block = re.search(r":root\{([^}]*)\}", text)
    assert block, "no :root tokens"
    return dict(pair.split(":", 1) for pair in block.group(1).split(";") if pair)


def test_logo_copies_match():
    mark = (ROOT / "brand" / "mark.svg").read_bytes()
    assert (ROOT / "landing" / "mark.svg").read_bytes() == mark
    assert (CONSOLE / "mark.svg").read_bytes() == mark


def test_tokens_match():
    brand = _tokens((ROOT / "brand" / "tokens.css").read_text())
    assert _tokens((ROOT / "landing" / "index.html").read_text()) == brand
    assert _tokens((CONSOLE / "console.css").read_text()) == brand


def test_verdict_words_match():
    site = (ROOT / "landing" / "index.html").read_text()
    console = (CONSOLE / "console.js").read_text()
    for word in ("Allowed", "Denied", "Разрешено", "Отказано"):
        assert f'"{word}"' in site and f'"{word}"' in console
