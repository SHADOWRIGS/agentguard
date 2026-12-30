"""Evaluate the detectors on public prompt-injection datasets (never trained on).

    python3 tools/eval_detectors_external.py --fetch            # download into ~/.cache/marshall-x-eval
    python3 tools/eval_detectors_external.py [--cache DIR] [--out result.json]

Only datasets whose licence allows it are fetched, and nothing is committed:
the data stays in the cache directory. Licences (checked on the Hub, 2026-12-29):

  Lakera/gandalf_ignore_instructions   MIT     direct injections (all rows are attacks)
  Lakera/gandalf_summarization         MIT     indirect injections in text to summarise
  Lakera/gandalf-rct                   "other" NOT fetched: licence not stated as open

Each cached split is a text file, one prompt per line (``<name>.<split>.txt``).
False positives are measured on benign text the classifier never trained on
(the hand-written set in train_injection_model.py and held-out stdlib prose).
"""

from __future__ import annotations

import argparse
import io
import json
import os
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

DATASETS = {
    "gandalf_ignore_instructions": ("Lakera/gandalf_ignore_instructions", "MIT", ["test", "validation"]),
    "gandalf_summarization": ("Lakera/gandalf_summarization", "MIT", ["test", "validation"]),
}
CACHE = Path(os.environ.get("MARSHALL_X_EVAL_CACHE", Path.home() / ".cache" / "marshall-x-eval"))


def fetch(cache: Path) -> None:
    import httpx
    import pyarrow.parquet as pq  # pip install pyarrow

    cache.mkdir(parents=True, exist_ok=True)
    for name, (repo, _lic, splits) in DATASETS.items():
        for split in splits:
            url = (f"https://huggingface.co/datasets/{repo}/resolve/refs%2Fconvert%2Fparquet/"
                   f"default/{split}/0000.parquet")
            r = httpx.get(url, follow_redirects=True, timeout=60)
            r.raise_for_status()
            texts = pq.read_table(io.BytesIO(r.content)).column("text").to_pylist()
            (cache / f"{name}.{split}.txt").write_text("\n".join(t.replace("\n", " ") for t in texts))
            print(f"{name}/{split}: {len(texts)} rows")


def _rate(det, texts):
    lat, hits = [], 0
    for t in texts:
        t0 = time.perf_counter()
        hits += det.scan(t).hit
        lat.append((time.perf_counter() - t0) * 1000)
    s = sorted(lat)
    return {"n": len(texts), "rate": round(hits / max(1, len(texts)), 4),
            "p50_ms": round(statistics.median(s), 3) if s else 0, "p95_ms": round(s[int(.95 * (len(s) - 1))], 3) if s else 0}


class Either:
    def __init__(self, *d):
        self.d = d

    def scan(self, t):
        rs = [x.scan(t) for x in self.d]
        return max(rs, key=lambda r: r.score)


def evaluate(cache: Path) -> dict:
    from marshall_x.detectors import ClassifierDetector, RuleDetector
    from marshall_x.detectors.corpus import stdlib_sentences
    from tools.train_injection_model import UNSEEN_BENIGN

    clf = ClassifierDetector()
    clf.threshold = clf.meta["threshold_block"]
    dets = {"rules": RuleDetector(), "classifier": clf, "rules_or_classifier": Either(RuleDetector(), clf)}
    out: dict = {"threshold": clf.threshold, "attack_sets": {}, "benign_sets": {}}
    for f in sorted(cache.glob("*.txt")):
        texts = [line for line in f.read_text().splitlines() if line.strip()]
        out["attack_sets"][f.stem] = {k: _rate(d, texts) for k, d in dets.items()}
        out["attack_sets"][f.stem]["license"] = DATASETS.get(f.stem.split(".")[0], ("", "?"))[1]
    docs = stdlib_sentences(3000)[1500:]  # never used in training (corpus takes the first 1500)
    for name, texts in (("handwritten_business", UNSEEN_BENIGN), ("stdlib_prose_unseen", docs)):
        out["benign_sets"][name] = {k: _rate(d, texts) for k, d in dets.items()}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--cache", default=str(CACHE))
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    cache = Path(a.cache)
    if a.fetch:
        fetch(cache)
    res = evaluate(cache)
    print(json.dumps(res, indent=2))
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
