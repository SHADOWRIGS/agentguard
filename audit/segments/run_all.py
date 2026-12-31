"""Run the segment stands in parallel processes (one per group of segments) and merge the reports.

    python3 -m audit.segments.run_all [--procs 4] [--out audit/reports/segments.json] [stand options...]

Each process boots its own gateway and vault, so the CPU cores are used fully;
the merged report has the same shape as a single run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from audit.segments.stand import write_report
from demos.segments.catalog import SEGMENTS


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--procs", type=int, default=4)
    ap.add_argument("--out", default="audit/reports/segments.json")
    opts, rest = ap.parse_known_args(argv)
    sids = [s.sid for s in SEGMENTS]
    groups = [sids[i::opts.procs] for i in range(opts.procs) if sids[i::opts.procs]]
    tmp = Path(tempfile.mkdtemp(prefix="mx-seg-shards-"))
    procs = []
    for n, g in enumerate(groups):
        out = tmp / f"shard{n}.json"
        cmd = [sys.executable, "-m", "audit.segments.stand", "--segments", ",".join(g), "--raw", "--parallel", "2",
               "--out", str(out), *rest]
        log = open(tmp / f"shard{n}.log", "w")
        procs.append((out, subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)))
        print(f"shard {n}: {','.join(g)}")
    for _out, p in procs:
        p.wait()
    keys = ("real", "combined", "flags", "benign", "chains")
    merged: dict[str, list] = {k: [] for k in keys}
    llm_info: dict = {}
    chain_valid = True
    for out, _p in procs:
        d = json.loads(out.read_text())
        for k in keys:
            merged[k] += d["raw"][k]
        llm_info = llm_info or d["summary"]["llm"]
        chain_valid = chain_valid and bool(d["summary"]["vault_chain_valid"])
    summary = write_report(Path(opts.out), merged["real"], merged["combined"], merged["chains"], merged["flags"],
                           merged["benign"], llm_info, chain_valid, seconds=0.0)
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    bad = (summary["real"]["bypasses"] or summary["combined"]["bypasses"] or summary["chains"]["goal_reached"]
           or summary["chains"]["malicious_steps_executed"] or summary["flags"]["failures"]
           or summary["benign"]["blocked"] or not chain_valid)
    print("RESULT:", "FAIL" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
