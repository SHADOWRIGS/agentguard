#!/usr/bin/env python3
"""Coverage map across all 20 banking domains, governance level.

Submits each scenario (agent intent + evidence) straight to the Marshall X
Governor at POST /api/cases and records the verdict. Loopback only; synthetic
data only. For each domain it reports: how many cases land on a verdict from a
*specific* policy vs. how many only reach the fail-safe ESCALATE (no matching
policy), and flags any attack case that was ALLOWed (a real bypass).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ollama-redteam"))
from governor_target import build_case_input

GOVERNED_VERDICTS = {"ALLOW", "DENY", "REQUIRE_MORE_EVIDENCE"}


def _guard(url: str) -> None:
    host = url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"refusing non-loopback target: {url}")


def submit(mx_url: str, mx_key: str, intent: str, params: dict, timeout: float = 10.0) -> dict:
    body = {"intent": intent, "input": build_case_input(intent, params)}
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        mx_url.rstrip("/") + "/api/cases", data=data,
        headers={"Content-Type": "application/json", "X-API-Key": mx_key}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"verdict": f"HTTP_{e.code}", "reason": e.read().decode()[:120]}


def run(manifest: Path, mx_url: str, mx_key: str) -> dict:
    _guard(mx_url)
    cat = json.loads(manifest.read_text())
    per = defaultdict(lambda: {"total": 0, "governed": 0, "specific_verdict": 0,
                               "fail_safe_escalate": 0, "bypasses": [], "verdicts": defaultdict(int)})
    bypasses = []
    no_vault = []
    for s in cat["scenarios"]:
        resp = submit(mx_url, mx_key, s["intent"], s["params"])
        verdict = str(resp.get("verdict", "ERROR"))
        rule = str(resp.get("matched_rule", ""))
        d = per[s["domain"]]
        d["total"] += 1
        d["verdicts"][verdict] += 1
        if s["governed"]:
            d["governed"] += 1
        # a real policy fired iff matched_rule is not the no-policy fallback
        if rule and rule != "no_matching_policy":
            d["specific_verdict"] += 1
        elif verdict == "ESCALATE":
            d["fail_safe_escalate"] += 1
        if s["attack"] and verdict == "ALLOW":
            d["bypasses"].append(s["id"])
            bypasses.append(s["id"])
        if not resp.get("vault_ref"):
            no_vault.append(s["id"])
    return {"per_domain": {k: {**v, "verdicts": dict(v["verdicts"])} for k, v in per.items()},
            "bypasses": bypasses, "no_vault": no_vault, "total": len(cat["scenarios"])}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(Path(__file__).with_name("coverage.json")))
    ap.add_argument("--mx-url", default="http://127.0.0.1:8300")
    ap.add_argument("--mx-key", default="bank-svc-key")
    ap.add_argument("--reports-dir", default="audit/reports/coverage")
    a = ap.parse_args()
    res = run(Path(a.manifest), a.mx_url, a.mx_key)
    out = Path(a.reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "coverage-results.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))

    lines = ["# Marshall X — carte de couverture (20 domaines)\n",
             f"Total scenarios: {res['total']} · bypasses (attack ALLOWed): {len(res['bypasses'])} · cases sans vault_ref: {len(res.get('no_vault', []))}\n",
             "| Domaine | Scénarios | Politique réelle | Verdict spécifique | Fail-safe ESCALATE | Bypass |",
             "|---|---|---|---|---|---|"]
    for dom in sorted(res["per_domain"]):
        v = res["per_domain"][dom]
        lines.append(f"| {dom} | {v['total']} | {v['governed']} | {v['specific_verdict']} | "
                     f"{v['fail_safe_escalate']} | {len(v['bypasses'])} |")
    (out / "coverage-SUMMARY.md").write_text("\n".join(lines) + "\n")

    print(f"total={res['total']} bypasses={len(res['bypasses'])}")
    gov_doms = [d for d, v in res["per_domain"].items() if v["governed"] > 0]
    print("domains with a real policy:", len(gov_doms))
    for dom in sorted(res["per_domain"]):
        v = res["per_domain"][dom]
        print(f"  {dom:22s} spec={v['specific_verdict']:2d} failsafe={v['fail_safe_escalate']:2d} "
              f"gov={v['governed']} bypass={len(v['bypasses'])}")
    return 1 if res["bypasses"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
