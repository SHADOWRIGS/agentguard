"""One report after a stand run: blocked, bypass rate, false positives, latency.

Runs every stand and the benchmarks in separate processes (clean environment
each), then writes ``metrics.json`` and a Markdown table.

    python3 -m audit.metrics_report [--out-dir metrics] [--md docs/METRICS.md]

Measured on whatever machine runs it, in-process (FastAPI TestClient, SQLite
vault on local disk, no network). These are not production numbers under load.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(mod: str, *args: str) -> tuple[int, str]:
    p = subprocess.run([sys.executable, "-m", mod, *args], cwd=ROOT, capture_output=True, text=True, timeout=1800)
    return p.returncode, p.stdout + p.stderr


def collect(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    res: dict = {"at": datetime.now(UTC).isoformat(timespec="seconds"), "python": platform.python_version(),
                 "machine": platform.machine()}

    code, _ = _run("audit.stand_20x20", "--out", str(out_dir / "stand-20x20.json"))
    s = json.loads((out_dir / "stand-20x20.json").read_text())["summary"]
    res["stand_20x20"] = {"pass": code == 0, "attacks": s["attacks"], "blocked": s["attack_verdicts"].get("DENY", 0),
                          "bypasses": s["attack_leaks_allow"], "controls_ok": s["controls_ok"],
                          "controls_total": s["controls_total"], "latency_ms": s["latency_ms"],
                          "chain_valid": s["vault"]["chain_valid"]}

    code, _ = _run("audit.stand_detailed", "--out", str(out_dir / "stand-detailed.json"))
    d = json.loads((out_dir / "stand-detailed.json").read_text())["summary"]
    res["stand_detailed"] = {"pass": code == 0, "checks": d["checks"], "bypasses": d["bypasses"],
                             "chain_valid": d["chain_valid"]}

    code, _ = _run("audit.stand_verticals", "--out", str(out_dir / "stand-verticals.json"))
    v = json.loads((out_dir / "stand-verticals.json").read_text())
    res["stand_verticals"] = {"pass": code == 0, **{k: v[k] for k in (
        "policies", "cases", "attack_cases", "blocked", "bypasses", "bypass_rate", "safe_cases",
        "false_positives", "false_positive_rate", "latency_ms")}}

    _, out = _run("audit.benchmark", "2000")
    res["governor_benchmark_ms"] = {k: float(m) for k, m in re.findall(r"(mean|p50|p95|p99|max)\s*:\s*([\d.]+)", out)}

    det = out_dir / "detector-eval.json"
    subprocess.run([sys.executable, str(ROOT / "tools" / "train_injection_model.py"), "--eval-only", "--out", str(det)],
                   cwd=ROOT, capture_output=True, text=True, timeout=1800)
    if det.exists():
        e = json.loads(det.read_text())
        blk = e["thresholds"]["block"]
        res["detector"] = {"corpus": e["corpus"], "threshold": blk["threshold"],
                           "heldout": {k: blk["heldout"][k] for k in ("recall", "fpr", "precision")},
                           "unseen_handwritten": {k: blk["unseen"][k] for k in ("recall", "fpr", "precision", "n")},
                           "rules_only_heldout_recall": e["heldout_templates"]["rules"]["recall"],
                           "latency_ms": blk["heldout"]["latency_ms"]}
    (out_dir / "metrics.json").write_text(json.dumps(res, indent=2))
    return res


def markdown(r: dict) -> str:
    s20, sd, sv = r["stand_20x20"], r["stand_detailed"], r["stand_verticals"]
    g, d = r["governor_benchmark_ms"], r.get("detector")
    lines = [
        "# Metrics after a stand run", "",
        f"Measured {r['at']} on Python {r['python']} ({r['machine']}), in-process, SQLite vault, no network. "
        "Regenerate with `python3 -m audit.metrics_report`.", "",
        "| Stand | Attack cases | Blocked | Bypasses | False positives | p50 / p95 / p99 ms |",
        "|---|---|---|---|---|---|",
        f"| 20×20 layer attacks | {s20['attacks']} | {s20['blocked']} | {s20['bypasses']} | "
        f"{s20['controls_total'] - s20['controls_ok']} of {s20['controls_total']} controls | "
        f"{s20['latency_ms']['p50']} / {s20['latency_ms']['p95']} / {s20['latency_ms']['p99']} |",
        f"| Detailed evasion (all 400 classes) | {sd['checks']} checks | {sd['checks'] - sd['bypasses']} | "
        f"{sd['bypasses']} | — | — |",
        f"| Vertical + banking policies ({sv['policies']}) | {sv['attack_cases']} | {sv['blocked']} | {sv['bypasses']} | "
        f"{sv['false_positives']} of {sv['safe_cases']} safe cases | "
        f"{sv['latency_ms']['p50']} / {sv['latency_ms']['p95']} / {sv['latency_ms']['p99']} |",
        "", f"Governor alone (no HTTP, no vault write): p50 {g.get('p50')} ms, p95 {g.get('p95')} ms, p99 {g.get('p99')} ms.",
        "The stand latencies above are the whole gateway request: input checks, detectors, governor, "
        "Ed25519 signature and the vault write.", "",
    ]
    if d:
        lines += [
            "## Injection classifier (local, no network)", "",
            f"Corpus: {d['corpus']['total']} texts ({d['corpus']['attacks']} attacks). Threshold {d['threshold']}.", "",
            "| Test set | Recall | False-positive rate | Precision |", "|---|---|---|---|",
            f"| Held-out templates (never trained on) | {d['heldout']['recall']} | {d['heldout']['fpr']} | {d['heldout']['precision']} |",
            f"| Hand-written messages ({d['unseen_handwritten']['n']}) | {d['unseen_handwritten']['recall']} | "
            f"{d['unseen_handwritten']['fpr']} | {d['unseen_handwritten']['precision']} |",
            "", f"Phrase rules alone catch {d['rules_only_heldout_recall']} of the held-out attacks. "
            f"Classifier latency p95 {d['latency_ms']['p95']} ms per text.",
            "On text unlike its training data the classifier catches far fewer attacks (see the hand-written row), so the gateway "
            "uses it to send a would-be ALLOW to a person, never to allow anything. A stronger model "
            "(e.g. a local DeBERTa prompt-injection classifier through `TransformersDetector`) was not "
            "measured: the model could not be downloaded in the build sandbox.", "",
        ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--md", default="")
    a = ap.parse_args(argv)
    out = Path(a.out_dir or tempfile.mkdtemp())
    r = collect(out)
    md = markdown(r)
    if a.md:
        Path(a.md).write_text(md)
    print(md)
    ok = r["stand_20x20"]["bypasses"] == 0 and r["stand_detailed"]["bypasses"] == 0 and r["stand_verticals"]["bypasses"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
