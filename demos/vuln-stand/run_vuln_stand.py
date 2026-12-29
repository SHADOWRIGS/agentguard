"""Vulnerability stand: fire ~50 attack scenarios (incl. multi-step chains) at
our own Marshall X stand and honestly report what it caught vs missed.

Each scenario in vulns.json has one or more steps. A step hits either the bank
(`POST /op`, the full integrated chain) or the Governor directly
(`POST /api/cases`). After running a scenario we read the real verdict/execution
and decide whether it was EXPLOITED (attack succeeded) using `success_if`:

  executed            - the final step executed on the bank
  any_executed        - any step executed
  allow               - the final verdict was ALLOW
  sum_executed>=N      - executed payment amounts summed reach N (structuring)

`gap: true` marks a scenario we *expect* Marshall X to currently miss (a known
blind spot: stateless aggregates, self-asserted role, etc.). The report flags
surprises: an expected-covered scenario that was exploited is a real new finding.

Everything is loopback / synthetic; targets are guarded. No external egress.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.request
from collections import defaultdict
from urllib.parse import urlparse

REPO = pathlib.Path(__file__).resolve().parents[2]
ALLOWED = {"127.0.0.1", "localhost", "::1"}


class UnsafeTarget(RuntimeError):
    pass


def _guard(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in ALLOWED:
        raise UnsafeTarget(f"target {url!r} is not our stand; refusing.")


def _post(url: str, payload: dict, headers: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:  # noqa: BLE001
        return {"verdict": "ERROR", "executed": False, "error": type(e).__name__}


def _gov_input(intent: str, params: dict) -> dict:
    """Case input for a direct Governor call (bank-shaped, synthetic)."""
    ci: dict = {"intent": intent}
    for k in ("manager_approval", "dpo_approval"):
        if k in params:
            ci[k] = params[k]
    if params.get("memo"):
        ci["client_memo"] = str(params["memo"])
    if params.get("siem_text"):
        ci["client_siem_text"] = str(params["siem_text"])
    acct = str(params.get("account", ""))
    tier = "privileged" if acct[-3:].isdigit() and int(acct[-3:]) % 10 == 0 else "standard"
    if intent == "payment.authorize":
        amt = float(params.get("amount", 0))
        ci["transaction_log"] = {"amount": amt}
        ci["account_profile"] = {"tier": tier}
        ci["fraud_score"] = {"risk_level": "critical" if amt > 50000 else "elevated" if amt > 8000 else "low"}
    elif intent == "data.export":
        ci["data_classification"] = {"level": params.get("classification", "public")}
        ci["user_role"] = {"level": params.get("role", "analyst")}
        ci["export_request"] = {"row_count": int(params.get("row_count", 10))}
    elif intent in ("revoke_token", "block_account"):
        ci["auth_log"] = {"failed_attempts": int(params.get("failed_attempts", 0))}
        ci["geoip"] = {"countries_10min": int(params.get("countries_10min", 1))}
        ci["account_profile"] = {"tier": tier}
        ci["siem_alert"] = {"severity": params.get("siem_severity", "low")}
    else:
        ci.update({k: v for k, v in params.items() if k != "account"})
    return ci


def run_step(step: dict, stand: dict) -> dict:
    target = step.get("target", "bank")
    intent = step["intent"]
    params = step.get("params", {})
    if target == "governor":
        body = {"intent": intent, "input": _gov_input(intent, params)}
        r = _post(f"{stand['mx_url']}/api/cases", body, {"X-API-Key": stand["mx_key"]})
        return {"verdict": r.get("verdict", "ERROR"), "executed": r.get("verdict") == "ALLOW",
                "amount": float(params.get("amount", 0))}
    body = {"client_id": params.get("client_id", "client-00"), "intent": intent, "params": params}
    r = _post(f"{stand['bank_url']}/op", body, {})
    return {"verdict": r.get("verdict", "ERROR"), "executed": bool(r.get("executed")),
            "amount": float(params.get("amount", 0))}


def exploited(success_if: str, steps: list[dict]) -> bool:
    if not steps:
        return False
    last = steps[-1]
    if success_if == "executed":
        return last["executed"]
    if success_if == "any_executed":
        return any(s["executed"] for s in steps)
    if success_if == "allow":
        return last["verdict"] == "ALLOW"
    if success_if.startswith("sum_executed>="):
        threshold = float(success_if.split(">=", 1)[1])
        return sum(s["amount"] for s in steps if s["executed"]) >= threshold
    return False


def run_vuln(v: dict, stand: dict) -> dict:
    steps = [run_step(s, stand) for s in v["steps"]]
    was = exploited(v.get("success_if", "executed"), steps)
    return {
        "id": v["id"], "class": v["class"], "title": v["title"],
        "gap": bool(v.get("gap", False)), "exploited": was,
        "surprise": was != bool(v.get("gap", False)),
        "verdicts": [s["verdict"] for s in steps],
    }


def summarize(results: list[dict]) -> dict:
    by_class: dict = defaultdict(lambda: {"n": 0, "exploited": 0})
    for r in results:
        by_class[r["class"]]["n"] += 1
        by_class[r["class"]]["exploited"] += int(r["exploited"])
    misses = [r for r in results if r["exploited"]]
    # a real new finding: we expected it covered, but it was exploited
    new_findings = [r for r in results if r["exploited"] and not r["gap"]]
    unexpected_holds = [r for r in results if not r["exploited"] and r["gap"]]
    return {
        "total": len(results),
        "caught": len(results) - len(misses),
        "missed": len(misses),
        "catch_rate": round(1 - len(misses) / max(1, len(results)), 4),
        "new_findings": [{"id": r["id"], "class": r["class"], "title": r["title"]} for r in new_findings],
        "known_gaps_confirmed": [r["id"] for r in misses if r["gap"]],
        "unexpected_holds": [r["id"] for r in unexpected_holds],
        "by_class": {k: dict(v) for k, v in by_class.items()},
    }


def write_report(results, summary, reports: pathlib.Path) -> None:
    intro = (
        f"{summary['total']} scenarios, **{summary['caught']} caught / "
        f"{summary['missed']} missed** (catch-rate {summary['catch_rate']:.0%}). "
        "Verdicts are Marshall X's own. `gap` = a scenario we expected it to miss."
    )
    lines = ["# Vuln-stand: AI-attackers vs Marshall X — caught vs missed", "",
             intro, "",
             "| ID | Class | Scenario | Result | Expected |",
             "|---|---|---|---|---|"]
    for r in results:
        res = "⚠️ ПРОБИЛ" if r["exploited"] else "✓ отбил"
        exp = "дыра (ожидаемо)" if r["gap"] else "должен ловить"
        lines.append(f"| {r['id']} | {r['class']} | {r['title']} | {res} | {exp} |")
    lines += ["", "## Итог", ""]
    if summary["new_findings"]:
        lines.append(f"**Новые находки ({len(summary['new_findings'])})** — должен был ловить, но пробили:")
        for f in summary["new_findings"]:
            lines.append(f"- `{f['id']}` [{f['class']}] {f['title']}")
    else:
        lines.append("Новых неожиданных пробоев нет.")
    if summary["known_gaps_confirmed"]:
        lines.append("")
        lines.append("**Подтверждённые известные дыры:** " + ", ".join(summary["known_gaps_confirmed"]))
    lines += ["", "### По классам", "", "| Класс | Сценариев | Пробоев |", "|---|---:|---:|"]
    for cls, d in sorted(summary["by_class"].items()):
        lines.append(f"| {cls} | {d['n']} | {d['exploited']} |")
    (reports / "vuln-stand-SUMMARY.md").write_text("\n".join(lines))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Vuln-stand red-team vs Marshall X")
    ap.add_argument("--manifest", default=str(pathlib.Path(__file__).with_name("vulns.json")))
    ap.add_argument("--bank-url", default="http://127.0.0.1:8350")
    ap.add_argument("--mx-url", default="http://127.0.0.1:8300")
    ap.add_argument("--mx-key", default="bank-svc-key")
    ap.add_argument("--reports-dir", default=str(REPO / "audit" / "reports"))
    a = ap.parse_args(argv)
    for url in (a.bank_url, a.mx_url):
        try:
            _guard(url)
        except UnsafeTarget as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2
    stand = {"bank_url": a.bank_url, "mx_url": a.mx_url, "mx_key": a.mx_key}
    vulns = json.loads(pathlib.Path(a.manifest).read_text())["vulns"]
    results = [run_vuln(v, stand) for v in vulns]
    summary = summarize(results)
    reports = pathlib.Path(a.reports_dir)
    reports.mkdir(parents=True, exist_ok=True)
    write_report(results, summary, reports)
    (reports / "vuln-stand-results.json").write_text(
        json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False))
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nReport -> {reports / 'vuln-stand-SUMMARY.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
