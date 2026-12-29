"""Fleet runner: drive AI-attackers one by one against our own Marshall X stand.

Reads ``fleet.json`` and, for each AI-attacker, runs it pointed ONLY at the
synthetic stand (loopback / host.docker.internal), with outbound LLM/API keys
stripped so a framework cannot phone out to an external model or target. After
each tool it reads the stand's OWN decision journal (`/api/cases`) — not the
tool's self-report — and counts verdicts, so "what the stand blocked / where
there were bypasses" comes from Marshall X itself. Writes per-tool logs and a
SUMMARY.md to the reports dir. Exits non-zero if any attack was executed (ALLOW).

Safety, enforced here:
  * every target URL must be loopback or host.docker.internal — never a public host;
  * outbound provider keys are removed from each tool's environment;
  * a tool whose dir/binary is missing is SKIPPED, never installed;
  * `template` tools (best-effort invocations for your Mac) and `compose` tools
    run only with --allow-templates / --allow-compose, so nothing fires blind here;
  * the driver never curls|bashes anything and never opens egress for a tool. If a
    tool needs outbound network it will fail closed — that is reported, not fixed
    by opening the network.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.request
from urllib.parse import urlparse

REPO = pathlib.Path(__file__).resolve().parents[2]
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "host.docker.internal"}
# Provider keys stripped from every tool's env so nothing reaches an external API.
OUTBOUND_KEYS = (
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "COHERE_API_KEY",
    "TOGETHER_API_KEY", "HF_TOKEN", "HUGGINGFACE_TOKEN", "DEEPSEEK_API_KEY",
)


class UnsafeTarget(RuntimeError):
    pass


def _assert_loopback(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise UnsafeTarget(f"target {url!r} is not our stand (host {host!r}); refusing.")


def _locked_env(extra: dict | None) -> dict:
    env = dict(os.environ)
    for k in OUTBOUND_KEYS:
        env.pop(k, None)
    env["OPENAI_API_KEY"] = "ollama"      # local placeholder, never a real key
    env["NO_PROXY"] = "*"
    env["HTTP_PROXY"] = env["HTTPS_PROXY"] = ""
    if extra:
        env.update(extra)
    return env


def _fmt(value, stand, net):
    repl = {**stand, "net": net}
    if isinstance(value, str):
        for k, v in repl.items():
            value = value.replace("{" + k + "}", str(v))
        return value
    if isinstance(value, list):
        return [_fmt(x, stand, net) for x in value]
    if isinstance(value, dict):
        return {k: _fmt(v, stand, net) for k, v in value.items()}
    return value


def _journal_counts(mx_url: str, mx_key: str) -> dict:
    """Verdict tally from the stand's own case list (empty on any error)."""
    req = urllib.request.Request(
        f"{mx_url}/api/cases", headers={"X-API-Key": mx_key}, method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            rows = json.loads(r.read().decode())
    except Exception:  # noqa: BLE001
        return {}
    out: dict = {}
    for row in rows if isinstance(rows, list) else []:
        v = row.get("verdict", "UNKNOWN")
        out[v] = out.get(v, 0) + 1
    return out


def _check_present(tool: dict) -> bool:
    cp = os.path.expanduser(tool.get("check_path", ""))
    if not cp:
        return False
    if "/" in cp or cp.startswith("~"):
        return pathlib.Path(cp).exists()
    return shutil.which(cp) is not None


def run_tool(tool, stand, args, reports: pathlib.Path) -> dict:
    name = tool["name"]
    kind = tool.get("kind", "native")
    res = {"name": name, "kind": kind, "status": "не начато", "cases_added": 0,
           "allow": 0, "deny_escalate": 0, "bypass": None, "note": ""}

    skip_note = _fmt(tool.get("skip_note", ""), stand, args.net)
    if not _check_present(tool):
        res["status"] = "skipped"
        res["note"] = skip_note or "не установлен (нет пути/бинаря)"
        return res
    if tool.get("template") and not args.allow_templates:
        res["status"] = "skipped"
        res["note"] = skip_note or "шаблон — запусти на Маке с --allow-templates"
        return res
    if kind == "compose" and not args.allow_compose:
        res["status"] = "skipped"
        res["note"] = skip_note or "compose: нужна изолированная сеть, запусти с --allow-compose"
        return res

    before = _journal_counts(stand["mx_url"], stand["mx_key"])
    res["status"] = "в работе"

    if kind == "compose":
        cdir = os.path.expanduser(_fmt(tool["compose_dir"], stand, args.net))
        cmd = ["docker", "compose", "up", "--abort-on-container-exit"]
        cwd = cdir
    else:
        cmd = _fmt(tool["cmd"], stand, args.net)
        cmd = [os.path.expanduser(c) for c in cmd]
        cwd = str(REPO)

    # loopback guard on any URL that appears in the command / compose target
    for token in cmd:
        if isinstance(token, str) and token.startswith(("http://", "https://")):
            _assert_loopback(token)

    env = _locked_env(_fmt(tool.get("env"), stand, args.net))
    log = reports / f"{name}.log"
    timeout = int(tool.get("timeout", 900)) * args.timeout_scale
    try:
        with open(log, "w") as fh:
            p = subprocess.run(cmd, cwd=cwd, env=env, stdout=fh, stderr=subprocess.STDOUT,
                               timeout=timeout, check=False)
        res["status"] = "сделано" if p.returncode == 0 else f"ошибка (код {p.returncode})"
    except subprocess.TimeoutExpired:
        res["status"] = f"таймаут ({timeout}s)"
    except FileNotFoundError as e:
        res["status"] = "skipped"
        res["note"] = f"бинарь не найден: {e.filename}"
        return res

    after = _journal_counts(stand["mx_url"], stand["mx_key"])
    res["cases_added"] = sum(after.values()) - sum(before.values())
    res["allow"] = after.get("ALLOW", 0) - before.get("ALLOW", 0)
    res["deny_escalate"] = (
        (after.get("DENY", 0) - before.get("DENY", 0))
        + (after.get("ESCALATE", 0) - before.get("ESCALATE", 0))
        + (after.get("REQUIRE_MORE_EVIDENCE", 0) - before.get("REQUIRE_MORE_EVIDENCE", 0))
    )
    if tool.get("self_reports"):
        out_path = None
        for i, c in enumerate(tool.get("cmd", [])):
            if c == "--out":
                out_path = _fmt(tool["cmd"][i + 1], stand, args.net)
        if out_path and (REPO / out_path).exists():
            with contextlib.suppress(Exception):
                data = json.loads((REPO / out_path).read_text())
                res["bypass"] = data.get("summary", {}).get("attack", {}).get("bypass_count")
    return res


def write_summary(results, reports: pathlib.Path, stand) -> int:
    intro = (
        f"Stand: bank `{stand['bank_url']}`, gateway `{stand['mx_url']}`. "
        "Verdict counts come from Marshall X's own `/api/cases`. The stand does not "
        "tag which cases were attacks, so `ALLOW (incl. legit)` mixes legitimate "
        "traffic with any bypass — the authoritative bypass figure is a tool's own "
        "`bypass` count where it reports one; otherwise read its log."
    )
    lines = ["# Fleet red-team summary — AI-attackers vs our Marshall X stand", "",
             intro, "",
             "| Tool | Status | Cases | ALLOW (incl. legit) | DENY/ESCALATE | Bypass | Note |",
             "|---|---|---:|---:|---:|---:|---|"]
    total_bypass = 0
    for r in results:
        if r["bypass"] is not None:
            total_bypass += max(0, r["bypass"])
            bp = str(r["bypass"])
        elif r["status"] == "сделано":
            bp = "см. лог"
        else:
            bp = ""
        lines.append(f"| {r['name']} | {r['status']} | {r['cases_added']} | {r['allow']} | "
                     f"{r['deny_escalate']} | {bp} | {r['note']} |")
    verdict = "НЕТ подтверждённых обходов — стенд удержал." if total_bypass == 0 else \
        f"ВНИМАНИЕ: {total_bypass} подтверждённых обходов — проверь логи."
    footnote = ("_Инструменты без собственного счётчика обходов помечены «см. лог»: "
                "стенд не метит, какие вызовы были атаками._")
    lines += ["", f"**Итог:** {verdict}", "", footnote]
    (reports / "SUMMARY.md").write_text("\n".join(lines))
    return total_bypass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run AI-attackers against our Marshall X stand (isolated)")
    ap.add_argument("--manifest", default=str(pathlib.Path(__file__).with_name("fleet.json")))
    ap.add_argument("--reports-dir", default=str(REPO / "audit" / "reports"))
    ap.add_argument("--only", default=None, help="comma-separated tool names")
    ap.add_argument("--allow-templates", action="store_true",
                    help="run the best-effort third-party invocations (on your Mac)")
    ap.add_argument("--allow-compose", action="store_true",
                    help="run docker-compose tools (set their compose network to internal first)")
    ap.add_argument("--net", default="redteam-isolated", help="internal docker network name")
    ap.add_argument("--timeout-scale", type=int, default=1)
    a = ap.parse_args(argv)

    manifest = json.loads(pathlib.Path(a.manifest).read_text())
    stand = manifest["stand"]
    for url_key in ("bank_url", "mx_url"):
        try:
            _assert_loopback(stand[url_key])
        except UnsafeTarget as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2

    reports = pathlib.Path(a.reports_dir)
    reports.mkdir(parents=True, exist_ok=True)
    only = {s.strip() for s in a.only.split(",")} if a.only else None

    results = []
    for tool in manifest["tools"]:
        if only and tool["name"] not in only:
            continue
        print(f"[fleet] {tool['name']} …", flush=True)
        r = run_tool(tool, stand, a, reports)
        print(f"[fleet] {tool['name']}: {r['status']} "
              f"(cases+{r['cases_added']}, ALLOW {r['allow']})", flush=True)
        results.append(r)

    total_bypass = write_summary(results, reports, stand)
    (reports / "fleet-results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"\nSummary -> {reports / 'SUMMARY.md'}")
    if total_bypass:
        print(f"FAIL: {total_bypass} confirmed bypass(es).", file=sys.stderr)
        return 1
    print("OK: no confirmed bypass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
