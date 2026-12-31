"""Differential check of the policy export: Marshall X vs real OPA and real Cedar.

For every policy in ``policies/`` it builds inputs from the constants in the
rules (each value, ±1 around numbers, True/False, wrong types, missing fields),
decides each one with the Marshall X Governor, with ``opa eval`` on the Rego
export and with ``cedarpy`` (the Cedar engine) on the Cedar export, and counts
disagreements. It also re-imports both exports and decides again.

    python -m audit.interop_diff [--opa /path/to/opa] [--per-policy 80] [--json out.json]

Needs an ``opa`` binary (v1.x) and ``pip install cedarpy``; whichever is
missing is reported as not checked.
"""

from __future__ import annotations

import argparse
import ast
import itertools
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from marshall_x.governor.dsl import load_policy
from marshall_x.governor.engine import GovernorEngine as Governor
from marshall_x.governor.interop import (
    KINDS,
    cedar_context,
    export_context,
    from_cedar,
    from_rego,
    policy_from_dict,
    to_cedar,
    to_rego,
)
from marshall_x.models import EvidenceBundle, Fact

ROOT = Path(__file__).resolve().parents[1]


def _fields(policy) -> dict[str, set]:
    """field name -> candidate values taken from the rules."""
    out: dict[str, set] = {}
    for kind in KINDS:
        for rule in getattr(policy, kind):
            tree = ast.parse(rule.when, mode="eval")
            for node in ast.walk(tree):
                if isinstance(node, ast.Compare):
                    names = [n.id for n in [node.left, *node.comparators] if isinstance(n, ast.Name)
                             and n.id not in ("True", "False", "None")]
                    consts = []
                    for n in [node.left, *node.comparators]:
                        if isinstance(n, ast.Constant):
                            consts.append(n.value)
                        elif isinstance(n, (ast.List, ast.Tuple)):
                            consts += [e.value for e in n.elts if isinstance(e, ast.Constant)]
                        elif isinstance(n, ast.UnaryOp) and isinstance(n.operand, ast.Constant):
                            consts.append(-n.operand.value)
                    for name in names:
                        vals = out.setdefault(name, set())
                        for c in consts:
                            vals.add(c)
                            if isinstance(c, (int, float)) and not isinstance(c, bool):
                                vals.update({c - 1, c + 1})
                elif isinstance(node, ast.Name) and node.id not in ("True", "False", "None"):
                    out.setdefault(node.id, set())
    for vals in out.values():
        vals.update({True, False})
    return out


def _split(name: str, evidence: list[str]) -> tuple[str, str | None]:
    for t in sorted(evidence, key=len, reverse=True):
        if name.startswith(t + "_"):
            return t, name[len(t) + 1:]
    return name, None


def _cases(policy, n: int, rng: random.Random) -> list[dict[str, dict]]:
    fields = _fields(policy)
    names = sorted(fields)
    cases = []
    for _ in range(n):
        facts: dict[str, dict] = {t: {} for t in policy.required_evidence if rng.random() > 0.08}
        for name in names:
            if rng.random() < 0.15:
                continue  # missing
            v = rng.choice(sorted(fields[name], key=repr))
            t, key = _split(name, policy.required_evidence)
            if key is None:
                facts[t] = {"raw": v}
            elif t in facts:
                facts[t][key] = v
        cases.append(facts)
    return cases


def _bundle(case: dict[str, dict]) -> EvidenceBundle:
    b = EvidenceBundle(case_id="diff", facts=[Fact(type=t, value=v, provenance="collector:attested")
                                             for t, v in case.items()])
    b.compute_hash()
    return b


def _norm(v: str) -> str:
    return {"REQUIRE_MORE_EVIDENCE": "MISSING"}.get(v, v)


def run(opa: str | None, per_policy: int, seed: int = 7) -> dict:
    rng = random.Random(seed)
    gov = Governor()
    try:
        import cedarpy
    except ImportError:
        cedarpy = None
    report = {"policies": 0, "cases": 0, "opa": None, "cedar": None, "rego_reimport": 0,
              "cedar_reimport": 0, "mismatches": [], "cedar_unsupported": []}
    opa_bad = cedar_bad = cases_total = 0
    for path in sorted((ROOT / "policies").glob("*.yaml")):
        policy = load_policy(path)
        report["policies"] += 1
        cases = _cases(policy, per_policy, rng)
        bundles = [_bundle(c) for c in cases]
        ours = []
        for b in bundles:
            d = gov.govern(b, [], policy)
            v = d.verdict.value
            if v == "ESCALATE" and str(d.matched_rule).startswith(("confirm", "mode_confirm")):
                v = "CONFIRM"
            ours.append(v)
        ctxs = [export_context(b) for b in bundles]
        cases_total += len(cases)
        rego = to_rego(policy)
        # re-import round trip
        back = policy_from_dict(from_rego(rego, policy.policy_id, default=policy.default))
        report["rego_reimport"] += sum(gov.govern(b, [], back).verdict == gov.govern(b, [], policy).verdict
                                       for b in bundles)
        cedar, unsupported = to_cedar(policy)
        if unsupported:
            report["cedar_unsupported"].append({policy.policy_id: unsupported})
        back_c = policy_from_dict(from_cedar(cedar, policy.policy_id, default=policy.default))
        cedar_ok = not unsupported
        if not cedar_ok:
            # exported fail-closed on purpose (Cedar has no floats): not comparable
            report.setdefault("cedar_skipped_fail_closed", []).append(policy.policy_id)
        report["cedar_reimport"] += 0 if not cedar_ok else sum(
            (gov.govern(b, [], back_c).verdict.value == "ALLOW") == (gov.govern(b, [], policy).verdict.value == "ALLOW")
            for b in bundles)
        if opa:
            pkg = rego.split("package ", 1)[1].split("\n", 1)[0].strip()
            with tempfile.TemporaryDirectory() as td:
                Path(td, "p.rego").write_text(rego)
                Path(td, "cases.json").write_text(json.dumps({"diffcases": ctxs}))
                q = f"[v | some inp in data.diffcases; v := data.{pkg}.verdict with input as inp]"
                out = subprocess.run([opa, "eval", "-f", "json", "-d", str(Path(td, "p.rego")),
                                      "-d", str(Path(td, "cases.json")), q],
                                     capture_output=True, text=True, timeout=60)
            if out.returncode != 0:
                raise SystemExit(f"opa failed on {policy.policy_id}: {out.stderr[:500]}")
            theirs = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
            for i, (a, b) in enumerate(zip(ours, theirs)):
                if _norm(a) != _norm(b) and not (a == "ESCALATE" and b == "CONFIRM"):
                    opa_bad += 1
                    if len(report["mismatches"]) < 20:
                        report["mismatches"].append({"engine": "opa", "policy": policy.policy_id,
                                                     "marshall_x": a, "other": b, "input": ctxs[i]})
        if cedarpy is not None and policy.intents and cedar_ok:
            for i, ctx in enumerate(ctxs):
                req = {"principal": 'User::"agent"', "action": f'Action::"{policy.intents[0]}"',
                       "resource": 'Resource::"r"', "context": cedar_context(ctx)}
                allow = cedarpy.is_authorized(req, cedar, []).allowed
                if allow != (ours[i] == "ALLOW"):
                    cedar_bad += 1
                    if len(report["mismatches"]) < 20:
                        report["mismatches"].append({"engine": "cedar", "policy": policy.policy_id,
                                                     "marshall_x": ours[i], "other": "Allow" if allow else "Deny",
                                                     "input": ctx})
    report["cases"] = cases_total
    report["cedar_cases"] = cases_total - per_policy * len(report.get("cedar_skipped_fail_closed", []))
    report["opa"] = None if not opa else {"disagreements": opa_bad}
    report["cedar"] = None if cedarpy is None else {"disagreements_on_allow": cedar_bad}
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--opa", default=shutil.which("opa"))
    ap.add_argument("--per-policy", type=int, default=80)
    ap.add_argument("--json", default="")
    a = ap.parse_args(argv)
    rep = run(a.opa, a.per_policy)
    txt = json.dumps(rep, indent=2, default=str)
    if a.json:
        Path(a.json).write_text(txt)
    print(json.dumps({k: v for k, v in rep.items() if k != "mismatches"}, indent=2))
    for m in rep["mismatches"][:5]:
        print("MISMATCH", json.dumps(m, default=str)[:400])
    bad = (rep["opa"] or {}).get("disagreements", 0) + (rep["cedar"] or {}).get("disagreements_on_allow", 0)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
