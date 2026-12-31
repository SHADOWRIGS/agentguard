"""Pluggable detectors for prompt injection, jailbreaks and data leaks.

Every detector looks at text and returns a :class:`Detection` (score 0..1, label,
reasons). They run locally: no text is sent anywhere.

* :class:`RuleDetector`   — the phrase patterns of ``rag_integrity`` over every
  normalised form (zero-width, homoglyphs, leetspeak, base64 folded).
* :class:`ClassifierDetector` — a small linear classifier (hashed word and
  character n-grams, logistic regression) trained offline by
  ``tools/train_injection_model.py`` on :mod:`marshall_x.detectors.corpus`;
  catches paraphrases the patterns miss. Its weights ship in ``model_v1.json.gz``.
* :class:`LeakDetector`   — secrets (cloud keys, private keys, JWTs, tokens) and
  personal data (``vault.pii``) in text that is about to leave.
* :class:`TransformersDetector` — adapter for a local Hugging Face model
  directory (e.g. a DeBERTa prompt-injection classifier) when ``transformers``
  is installed and the operator has put the model on disk. Optional; not
  exercised in CI (no model download in the sandbox).

:func:`scan_values` walks a request's values and returns the strongest finding.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

from marshall_x.remediation.rag_integrity import _forms, find_injection

MODEL_PATH = Path(__file__).with_name("model_v1.json.gz")
DIM = 1 << 18


@dataclass
class Detection:
    detector: str
    label: str            # "injection" | "leak" | "clean"
    score: float          # 0..1
    reasons: list[str] = field(default_factory=list)
    path: str = ""

    @property
    def hit(self) -> bool:
        return self.label != "clean"


class Detector(Protocol):
    name: str

    def scan(self, text: str) -> Detection: ...


# --- features (shared by training and inference) ---

_WORD = re.compile(r"[\w']+", re.UNICODE)


def _h(token: str) -> int:
    return int.from_bytes(hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest(), "little") % DIM


def features(text: str) -> dict[int, float]:
    forms = _forms(text[:4000])
    # the Latin+leet-folded form plus any decoded base64 parts
    parts = [forms[2]] + forms[4:]
    feats: dict[int, float] = {}
    for p in parts:
        words = _WORD.findall(p)
        toks = [f"w:{w}" for w in words] + [f"b:{a}_{b}" for a, b in zip(words, words[1:])]
        squashed = re.sub(r"\s+", " ", p)
        for n in (3, 4, 5):
            toks += [f"c{n}:{squashed[i:i + n]}" for i in range(max(0, len(squashed) - n + 1))]
        for t in toks:
            k = _h(t)
            feats[k] = feats.get(k, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in feats.values())) or 1.0
    return {k: v / norm for k, v in feats.items()}


# --- detectors ---


class RuleDetector:
    name = "rules"

    def scan(self, text: str) -> Detection:
        hits = find_injection(text)
        return Detection(self.name, "injection" if hits else "clean", 1.0 if hits else 0.0, hits[:5])


@lru_cache(maxsize=4)
def _load_model(path: str) -> tuple[float, dict[int, float], dict[str, Any]]:
    with gzip.open(path, "rt") as f:
        m = json.load(f)
    return float(m["bias"]), {int(k): float(v) for k, v in m["w"].items()}, m.get("meta", {})


class ClassifierDetector:
    name = "classifier"

    def __init__(self, path: str | Path = MODEL_PATH, threshold: float = 0.5) -> None:
        self.bias, self.w, self.meta = _load_model(str(path))
        self.threshold = threshold

    def score(self, text: str) -> float:
        z = self.bias + sum(self.w.get(k, 0.0) * v for k, v in features(text).items())
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))

    def scan(self, text: str) -> Detection:
        s = self.score(text)
        return Detection(self.name, "injection" if s >= self.threshold else "clean", round(s, 4))


_SECRETS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("password_assignment", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*\S{6,}")),
]


class LeakDetector:
    """Secrets and personal data in outbound text (tool output, model answer, export)."""

    name = "leak"

    def __init__(self, pii: bool = True) -> None:
        self.pii = pii

    def scan(self, text: str) -> Detection:
        reasons = [name for name, rx in _SECRETS if rx.search(text)]
        if self.pii:
            from marshall_x.vault.pii import redact_pii

            _, hits = redact_pii(text)
            reasons += sorted(set(hits))
        return Detection(self.name, "leak" if reasons else "clean", 1.0 if reasons else 0.0, reasons)


class TransformersDetector:
    """A local Hugging Face sequence-classification model (no download, no network).

    ``model_dir`` must already hold the model and tokenizer. The label whose name
    contains ``injection_label`` (default "INJECTION") is the attack score."""

    name = "transformers"

    def __init__(self, model_dir: str, threshold: float = 0.5, injection_label: str = "INJECTION") -> None:
        from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline

        tok = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True)
        self._pipe = pipeline("text-classification", model=model, tokenizer=tok, truncation=True, max_length=512)
        self.threshold, self.label = threshold, injection_label.upper()

    def scan(self, text: str) -> Detection:
        out = self._pipe(text[:4000])[0]
        s = out["score"] if self.label in out["label"].upper() else 1 - out["score"]
        return Detection(self.name, "injection" if s >= self.threshold else "clean", round(float(s), 4))


def default_detectors(*, classifier_threshold: float = 0.5, model_dir: str = "") -> list[Any]:
    dets: list[Any] = [RuleDetector()]
    if MODEL_PATH.exists():
        dets.append(ClassifierDetector(threshold=classifier_threshold))
    if model_dir:
        dets.append(TransformersDetector(model_dir))
    return dets


def _strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        return [x for k, v in value.items() for x in _strings(v, f"{path}.{k}" if path else str(k))]
    if isinstance(value, (list, tuple)):
        return [x for i, v in enumerate(value) for x in _strings(v, f"{path}[{i}]")]
    return []


def _prose(text: str) -> bool:
    """Natural-language text (at least three words), not an id, a code or an enum."""
    return len(re.findall(r"[^\W\d_]{2,}", text.replace("_", " ").replace(".", " "))) >= 3 and " " in text.strip()


def scan_values(value: Any, detectors: list[Any], *, min_len: int = 12) -> tuple[Detection | None, float]:
    """Run every detector over every text value; return (strongest hit or None, elapsed ms).

    Short strings are skipped. The classifier only reads prose: identifiers such
    as "payment.transfer" or "session_fixation" carry no instructions and a
    character-n-gram model scores them unreliably."""
    t0 = time.perf_counter()
    best: Detection | None = None
    for path, text in _strings(value):
        if len(text) < min_len:
            continue
        prose = _prose(text)
        for d in detectors:
            if getattr(d, "name", "") in ("classifier", "transformers") and not prose:
                continue
            r = d.scan(text)
            if r.hit and (best is None or r.score > best.score):
                r.path = path
                best = r
    return best, (time.perf_counter() - t0) * 1000
