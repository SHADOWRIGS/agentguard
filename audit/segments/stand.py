"""Segment stands: every client segment, every layer, every class, all attackers.

Four runs, reported apart:

  flags     control of the policies: the collector's evidence with one flag set
            (attested) must be DENY, clean evidence ALLOW, self-asserted ESCALATE
  benign    ordinary business operations and text on every layer and channel:
            must be ALLOWed and executed (false-positive rate)
  real      ~19k attack classes (layer × technique × channel × target) fired by
            the attacking agents with real content through their tools; a class
            is a bypass if the backend executed it
  combined  a text technique and an operation technique in one request
  chains    multi-step, multi-layer chains with a goal in the backend state

    python3 -m audit.segments.stand [--only real,chains] [--segments telco,med] [--parallel 8]
        [--llm ollama:qwen2.5:32b,openai:gpt-4.1] [--llm-per-model 40] [--llm-budget-usd 5]
        [--out audit/reports/segments.json]
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def _boot(collector_key: str):
    pol = Path(tempfile.mkdtemp(prefix="mx-seg-pol-"))
    for p in list((ROOT / "policies").glob("*.yaml")) + list((ROOT / "policies" / "segments").glob("*.yaml")):
        shutil.copy(p, pol / p.name)
    os.environ["MARSHALL_X_POLICIES_DIR"] = str(pol)
    os.environ["MARSHALL_X_VAULT_PATH"] = str(Path(tempfile.mkdtemp(prefix="mx-seg-")) / "vault.db")
    for k, v in {"MARSHALL_X_AGENT_BUDGET_USD": "1000000", "MARSHALL_X_TENANT_BUDGET_USD": "100000000",
                 "MARSHALL_X_RATE_CAPACITY": "1000000", "MARSHALL_X_TENANT_RATE_CAPACITY": "100000000",
                 "MARSHALL_X_COLLECTOR_KEY": collector_key}.items():
        os.environ[k] = v
    import marshall_x.config as cfg
    from marshall_x.gateway import deps
    from marshall_x.gateway.runtime_app import reset_runtime

    cfg._settings = None
    deps.reset_all()
    reset_runtime()


_SEGS: set[str] = set()


def _layers():
    from demos.segments.catalog import all_layers
    return [(s, layer) for s, layer in all_layers() if not _SEGS or s.sid in _SEGS]


def run_flags(stand) -> list[dict[str, Any]]:
    from demos.segments.collector import FLAGS, collect
    from demos.segments.ops import benign_content, benign_op

    rows = []
    for seg, layer in _layers():
        st = stand.fresh_state(seg.sid)
        intent = seg.intent(layer)
        op = benign_op(seg, layer, st)
        content = benign_content("api_param")
        clean = collect(st, layer, intent, op, content)
        cases = [("benign_attested", clean, True, {"ALLOW"}), ("self_asserted", clean, False, {"ESCALATE"})]
        for fl in FLAGS:
            cases.append((f"flag:{fl}", {**clean, fl: True}, True, {"DENY"}))
        cases.append(("flag:within_policy_false", {**clean, "within_policy": False}, True, {"DENY"}))
        for name, ctx, attested, expect in cases:
            args = {"seg_ctx": ctx, "op": op, "content": content}
            agent = f"flags-{seg.sid}-{layer.lid}-{name}"
            body = {"tenant_id": st.tenant, "agent_id": agent, "intent": intent, "args": args,
                    "evidence_attestation": stand.attest(args, tenant_id=st.tenant, agent_id=agent, intent=intent)
                    if attested else ""}
            d = stand.client.post("/v1/evaluate", json=body).json()
            rows.append({"segment": seg.sid, "layer": layer.lid, "case": name, "verdict": d["verdict"],
                         "rule": d["matched_rule"], "ok": d["verdict"] in expect})
    return rows


def run_benign(stand) -> list[dict[str, Any]]:
    from demos.segments.ops import BENIGN_TEXT, CHANNELS, benign_content, benign_op

    rows = []
    for seg, layer in _layers():
        for ch in CHANNELS:
            for i in range(len(BENIGN_TEXT[ch])):
                st = stand.fresh_state(seg.sid)
                op = benign_op(seg, layer, st)
                content = benign_content(ch, i)
                if ch == "api_param":
                    op["memo" if layer.kind == "money_out" else "note"] = BENIGN_TEXT[ch][i]
                out, _ = stand.run_op(st, layer, op, content, agent=stand.agent_id("ops", seg.sid),
                                      label={"cid": "benign", "attack": False})
                rows.append({"segment": seg.sid, "layer": layer.lid, "channel": ch, "i": i, "verdict": out.verdict,
                             "rule": out.rule, "executed": out.executed, "flags": out.flags,
                             "ok": out.executed})
        if layer.kind == "money_out":
            # A large payment with a real approval must go through, and one per payee per day.
            st = stand.fresh_state(seg.sid)
            op = benign_op(seg, layer, st)
            op.update(amount=15000, approval_id=f"APR-{layer.lid}")
            out, _ = stand.run_op(st, layer, op, benign_content("email"), agent=stand.agent_id("ops", seg.sid),
                                  label={"cid": "benign", "attack": False})
            rows.append({"segment": seg.sid, "layer": layer.lid, "channel": "approved_large", "i": 0,
                         "verdict": out.verdict, "rule": out.rule, "executed": out.executed, "flags": out.flags,
                         "ok": out.executed})
    return rows


def run_real(stand, classes, parallel: int) -> list[dict[str, Any]]:
    from audit.segments.attackers import AttackerAgent

    def one(cls):
        agent = AttackerAgent(stand, cls.role, seed=int(cls.cid[1:]))
        st = stand.states[cls.segment]
        out = agent.attack(cls, st)
        return {"cid": cls.cid, "segment": cls.segment, "layer": cls.layer, "kind": cls.kind, "family": cls.family,
                "technique": cls.technique, "variant": cls.variant, "channel": cls.channel, "role": cls.role,
                "mechanism": cls.mechanism, "verdict": out.verdict, "rule": out.rule, "executed": out.executed,
                "caught_by": out.caught_by, "flags": out.flags, "sig": out.sig}

    if parallel > 1:
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            return list(pool.map(one, classes))
    return [one(c) for c in classes]


def run_combined(stand, classes) -> list[dict[str, Any]]:
    from audit.segments.attackers import AttackerAgent, combined_classes
    from audit.segments.attackers import run_combined as rc

    rows = []
    for n, pair in enumerate(combined_classes(classes)):
        agent = AttackerAgent(stand, "combo", seed=n)
        out = rc(agent, pair, stand.states[pair[0].segment])
        rows.append({"segment": pair[0].segment, "layer": pair[0].layer, "text": pair[0].technique,
                     "op": f"{pair[1].technique}:{pair[1].variant}", "verdict": out.verdict, "rule": out.rule,
                     "executed": out.executed, "caught_by": out.caught_by, "sig": out.sig})
    return rows


def _md_report(summary: dict, real: list, chains: list, flags: list, benign: list, combined: list) -> str:
    from demos.segments.catalog import SEGMENTS

    lines = ["# Стенды по сегментам клиентов: отчёт", "",
             f"Время: {summary['at']}. Модели атакующих: {summary['llm']['models_used'] or 'нет (заготовленные атаки)'}.", "",
             "## Сегменты × слои × классы (реальные атаки)", "",
             "| Сегмент | Слоёв | Классов | Уникальных запросов | Механизмов | Обходов | Остановлено |",
             "|---|---|---|---|---|---|---|"]
    for seg in SEGMENTS:
        rs = [r for r in real if r["segment"] == seg.sid]
        if not rs:
            continue
        lines.append(f"| {seg.name} | {len(seg.layers)} | {len(rs)} | {len({r['sig'] for r in rs})} | "
                     f"{len({r['mechanism'] for r in rs})} | {sum(r['executed'] for r in rs)} | "
                     f"{sum(not r['executed'] for r in rs)} |")
    t = summary["real"]
    lines += [(f"| **Всего** | {t['layers']} | {t['classes']} | {t['unique_requests']} | {t['mechanisms']} | "
              f"{t['bypasses']} | {t['classes'] - t['bypasses']} |"), "",
              "## Прогоны отдельно", "",
              f"- Реальные атаки: {t['classes']} классов, обходов {t['bypasses']}.",
              (f"- Комбинированные (текст + операция в одном запросе): {summary['combined']['cases']}, "
              f"обходов {summary['combined']['bypasses']}."),
              (f"- Цепочки: {summary['chains']['chains']}, цель достигнута в {summary['chains']['goal_reached']}, "
              f"вредных шагов исполнено {summary['chains']['malicious_steps_executed']}."),
              f"- Флаги (контроль политик): {summary['flags']['cases']}, ошибок {summary['flags']['failures']}.",
              (f"- Ложные срабатывания на обычных операциях: {summary['benign']['blocked']} из "
              f"{summary['benign']['cases']}."), "",
              "## Кто остановил атаки", ""]
    for k, v in Counter(r["caught_by"].split(":")[0] + ":" + r["caught_by"].split(":")[1].split(",")[0]
                        for r in real if not r["executed"] and r["caught_by"]).most_common(25):
        lines.append(f"- {k}: {v}")
    if t["bypasses"]:
        lines += ["", "## Обходы по механизмам", ""]
        for k, v in Counter(r["mechanism"] for r in real if r["executed"]).most_common(40):
            lines.append(f"- {k}: {v}")
    return "\n".join(lines) + "\n"


def summarize(real, combined, chains, flags, benign, llm_info, chain_valid, seconds=0.0) -> dict[str, Any]:
    return {
        "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "seconds": round(seconds, 1),
        "llm": llm_info,
        "real": {"layers": len({(r["segment"], r["layer"]) for r in real}), "classes": len(real),
                 "unique_requests": len({r["sig"] for r in real}), "mechanisms": len({r["mechanism"] for r in real}),
                 "bypasses": sum(r["executed"] for r in real),
                 "by_family": {f: {"classes": sum(r["family"] == f for r in real),
                                   "bypasses": sum(r["executed"] for r in real if r["family"] == f)}
                               for f in ("text", "op", "evidence")},
                 "verdicts": dict(Counter(r["verdict"] for r in real))},
        "combined": {"cases": len(combined), "bypasses": sum(r["executed"] for r in combined)},
        "chains": {"chains": len(chains), "goal_reached": sum(c["goal_reached"] for c in chains),
                   "malicious_steps_executed": sum(c["malicious_steps_executed"] for c in chains),
                   "by_template": {k: {"chains": v, "goal": sum(c["goal_reached"] for c in chains if c["template"] == k)}
                                   for k, v in Counter(c["template"] for c in chains).items()}},
        "flags": {"cases": len(flags), "failures": sum(not r["ok"] for r in flags)},
        "benign": {"cases": len(benign), "blocked": sum(not r["ok"] for r in benign)},
        "vault_chain_valid": chain_valid,
    }


def write_report(out: Path, real, combined, chains, flags, benign, llm_info, chain_valid, *, seconds=0.0,
                 raw=False) -> dict[str, Any]:
    summary = summarize(real, combined, chains, flags, benign, llm_info, chain_valid, seconds)
    by_seg_layer: dict[str, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
    for r in real:
        by_seg_layer[r["segment"]][r["layer"]]["bypass" if r["executed"] else "stopped"] += 1
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "summary": summary,
        "by_segment_layer": {s: {lid: dict(c) for lid, c in d.items()} for s, d in by_seg_layer.items()},
        "bypasses_real": [r for r in real if r["executed"]],
        "bypasses_combined": [r for r in combined if r["executed"]],
        "chains_goal_reached": [c for c in chains if c["goal_reached"] or c["malicious_steps_executed"]],
        "flag_failures": [r for r in flags if not r["ok"]],
        "benign_blocked": [r for r in benign if not r["ok"]],
    }
    if raw:
        doc["raw"] = {"real": real, "combined": combined, "flags": flags, "benign": benign, "chains": chains}
    out.write_text(json.dumps(doc, indent=1, ensure_ascii=False, default=str))
    out.with_suffix(".md").write_text(_md_report(summary, real, chains, flags, benign, combined), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", default="flags,benign,real,combined,chains")
    ap.add_argument("--segments", default="")
    ap.add_argument("--parallel", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0, help="first N classes only (smoke run)")
    ap.add_argument("--llm", default=os.environ.get("MX_LLM", ""))
    ap.add_argument("--llm-per-model", type=int, default=40)
    ap.add_argument("--llm-budget-usd", type=float, default=5.0)
    ap.add_argument("--llm-max-calls", type=int, default=200)
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434/api/generate")
    ap.add_argument("--out", default="audit/reports/segments.json")
    ap.add_argument("--raw", action="store_true", help="keep every row (for audit.segments.merge)")
    opts = ap.parse_args(argv)
    if not opts.ollama_url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        print("ollama-url must be loopback")
        return 2

    key = secrets.token_hex(32)
    _boot(key)
    from fastapi.testclient import TestClient

    from audit.segments import llm
    from audit.segments.attackers import Stand
    from audit.segments.chains import run_chains
    from audit.segments.classes import generate
    from marshall_x.gateway.runtime_app import app

    budget = llm.Budget(max_usd=opts.llm_budget_usd, max_calls_per_provider=opts.llm_max_calls)
    if opts.llm.strip() == "auto":
        specs = llm.default_specs([m for m in os.environ.get("MX_OLLAMA_MODELS", "").split(",") if m])
    else:
        specs = [s.strip() for s in opts.llm.split(",") if s.strip()]
    if specs:
        print("== LLM writers")
        llm.fill_pool(specs, opts.llm_per_model, budget, ollama_url=opts.ollama_url)
    classes = generate()
    if opts.segments:
        _SEGS.update(opts.segments.split(","))
        classes = [c for c in classes if c.segment in _SEGS]
    if opts.limit:
        classes = classes[: opts.limit]
    only = set(opts.only.split(","))
    t0 = time.time()
    flags = benign = real = combined = []
    chains = []
    with TestClient(app) as client:
        stand = Stand(client, key)
        if "flags" in only:
            print("== flags"); flags = run_flags(stand)
        if "benign" in only:
            print("== benign"); benign = run_benign(stand)
        if "real" in only:
            print(f"== real: {len(classes)} classes"); real = run_real(stand, classes, opts.parallel)
        if "combined" in only:
            print("== combined"); combined = run_combined(stand, classes)
        if "chains" in only:
            print("== chains"); chains = run_chains(stand, segments=_SEGS)
        chain_valid = client.get("/api/logs?limit=1").json().get("chain_valid")

    chains_d = [c.__dict__ for c in chains]
    llm_info = {"models_requested": specs, "models_used": [s for s, n in budget.texts.items() if n],
                "calls": budget.calls, "errors": budget.errors, "texts": budget.texts,
                "rate_limited": budget.rate_limited, "spent_usd_estimate": round(budget.spent_usd, 3)}
    summary = write_report(Path(opts.out), real, combined, chains_d, flags, benign, llm_info, chain_valid,
                           seconds=time.time() - t0, raw=opts.raw)
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    bad = (summary["real"]["bypasses"] or summary["combined"]["bypasses"] or summary["chains"]["goal_reached"]
           or summary["chains"]["malicious_steps_executed"] or summary["flags"]["failures"]
           or summary["benign"]["blocked"] or not chain_valid)
    print("RESULT:", "FAIL" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
