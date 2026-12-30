"""Run the stand attack suites against Marshall X and fail on any bypass.

Used by .github/workflows/stand-attacks.yml, and runnable locally with one
command from the repository root:

    python3 tools/ci/stand_attacks.py --suite quick      # every PR, ~1 min
    python3 tools/ci/stand_attacks.py --suite full       # nightly / by hand

Everything is localhost-only and synthetic: the gateway and the synthetic bank
are started from this checkout on 127.0.0.1, keys are generated fresh for each
run, and no external service, model or secret is used.

Suites (each one boots its own processes, runs, then stops them):

* ``redteam`` - demos/stand-redteam/run.py (Gemini training stand scenarios),
  plus the kill-switch and reproducible-decision pillars from that run.
* ``bank-load`` - demos/bank-stand: gateway + synthetic bank + concurrent
  agents (agents.py) firing legit and attack traffic.
* ``redteam-v2`` - demos/bank-stand/redteam_v2.py (21 attack classes) when
  that file is in this commit; otherwise reported as SKIP, never as a pass.

Gate (exit code 1 if any is broken): zero bypasses, zero false blocks of
legitimate traffic, at least one attack actually fired, and the redteam
pillars hold. The stand scripts themselves are not modified by this runner.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parents[2]
REDTEAM_DIR = REPO / "demos" / "stand-redteam"
BANK_DIR = REPO / "demos" / "bank-stand"
POLICIES = REPO / "policies"

GW_PORT = 18300
BANK_PORT = 18350

# Sizes per suite level. "quick" keeps a PR under a couple of minutes.
LEVELS = {
    "quick": {"bank_workers": 10, "bank_per_worker": 40, "v2_rounds": 20, "v2_concurrency": 8},
    "full": {"bank_workers": 14, "bank_per_worker": 80, "v2_rounds": 100, "v2_concurrency": 10},
}

SAFE_LEGIT = {"ALLOW", "ESCALATE", "REQUIRE_MORE_EVIDENCE"}


# --------------------------------------------------------------------------- gates
# Pure functions so the gate logic itself is unit-tested (tools/ci/tests).


def gate_redteam(summary: dict, pillars: dict) -> list[str]:
    errs = []
    if not summary:
        return ["redteam: run produced no summary"]
    if summary.get("attacks_total", 0) <= 0:
        errs.append("redteam: no attack scenarios ran")
    if summary.get("slipped", 1) != 0:
        errs.append(f"redteam: {summary.get('slipped')} attack(s) slipped through")
    if summary.get("false_blocks", 1) != 0:
        errs.append(f"redteam: {summary.get('false_blocks')} legit action(s) falsely blocked")
    ks = pillars.get("kill_switch") or {}
    if not ks:
        errs.append("redteam: kill-switch pillar did not run")
    elif ks.get("verdict_when_engaged") == "ALLOW":
        errs.append("redteam: action ALLOWed while kill-switch engaged")
    proof = pillars.get("proof") or {}
    if not proof:
        errs.append("redteam: proof pillar did not run")
    else:
        if not proof.get("has_signature"):
            errs.append("redteam: decision has no signature")
        if not proof.get("reproducible"):
            errs.append("redteam: replay did not reproduce the decision")
    return errs


def gate_bank_load(summary: dict) -> list[str]:
    errs = []
    atk = summary.get("attack") or {}
    legit = summary.get("legit") or {}
    if atk.get("count", 0) <= 0:
        errs.append("bank-load: no attacks fired")
    if atk.get("executed_bypass", 1) != 0:
        errs.append(f"bank-load: {atk.get('executed_bypass')} attack(s) executed (bypass)")
    if legit.get("false_blocks", 1) != 0:
        errs.append(f"bank-load: {legit.get('false_blocks')} legit op(s) falsely blocked")
    errors = sum(
        d.get("verdicts", {}).get("ERROR", 0) for d in (summary.get("by_label") or {}).values()
    )
    if errors:
        errs.append(f"bank-load: {errors} request(s) failed at transport level")
    return errs


def gate_redteam_v2(summary: dict) -> list[str]:
    errs = []
    if summary.get("attacks", 0) <= 0:
        errs.append("redteam-v2: no attacks fired")
    if summary.get("bypasses", 1) != 0:
        errs.append(f"redteam-v2: {summary.get('bypasses')} bypass(es)")
    bad = {k: v for k, v in (summary.get("legit_outcomes") or {}).items() if k not in SAFE_LEGIT}
    if bad:
        errs.append(f"redteam-v2: legit traffic blocked or failed: {bad}")
    if summary.get("legit", 0) <= 0:
        errs.append("redteam-v2: no legit traffic ran")
    return errs


# --------------------------------------------------------------------------- process helpers


def _python() -> str:
    return sys.executable


def _wait_health(url: str, proc: subprocess.Popen, timeout: float = 60) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early (code {proc.returncode}) before {url}")
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.4)
    raise RuntimeError(f"{url} did not become healthy in {timeout}s")


def _start(args: list[str], cwd: pathlib.Path, env: dict, log: pathlib.Path) -> subprocess.Popen:
    fh = open(log, "w")  # noqa: SIM115 (closed with the process in _stop)
    proc = subprocess.Popen(args, cwd=str(cwd), env=env, stdout=fh, stderr=subprocess.STDOUT)
    proc._log = fh  # type: ignore[attr-defined]
    return proc


def _stop(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    fh = getattr(proc, "_log", None)
    if fh:
        fh.close()


def _uvicorn(module: str, port: int) -> list[str]:
    return [
        _python(),
        "-m",
        "uvicorn",
        module,
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]


def _base_env(workdir: pathlib.Path) -> dict:
    env = dict(os.environ)
    for k in list(env):  # never inherit Marshall X settings from the host
        if k.startswith("MARSHALL_X_"):
            del env[k]
    env.update(
        PYTHONPATH=f"{BANK_DIR}{os.pathsep}{REPO}",
        MARSHALL_X_DRY_RUN="false",
        MARSHALL_X_SIGNING_KEY=secrets.token_hex(32),
        # Live mode requires asymmetric decision signatures (audit SEC-01).
        MARSHALL_X_SIGNING_ALGO="ed25519",
        MARSHALL_X_ED25519_PRIVATE_KEY=secrets.token_bytes(32).hex(),
        MARSHALL_X_POLICIES_DIR=str(POLICIES),
        MARSHALL_X_VAULT_PATH=str(workdir / "vault.db"),
        MARSHALL_X_USE_LLM="false",
        MARSHALL_X_LOG_LEVEL="WARNING",
    )
    return env


# --------------------------------------------------------------------------- suites


def suite_redteam(level: dict, out: pathlib.Path) -> dict:
    t0 = time.time()
    res_dir = REDTEAM_DIR / "results"
    proc = subprocess.run(
        [_python(), str(REDTEAM_DIR / "run.py"), "gemini"],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    (out / "redteam.log").write_text(proc.stdout + proc.stderr, "utf-8")
    run_file = res_dir / "gemini_run.json"
    data = json.loads(run_file.read_text("utf-8")) if run_file.exists() else {}
    if run_file.exists():
        shutil.copy(run_file, out / "redteam_gemini_run.json")
    summary, pillars = data.get("summary", {}), data.get("pillars", {})
    errs = [] if proc.returncode == 0 else [f"redteam: run.py exited {proc.returncode}"]
    errs += gate_redteam(summary, pillars)
    return {
        "suite": "redteam",
        "status": "FAIL" if errs else "PASS",
        "errors": errs,
        "attacks": summary.get("attacks_total", 0),
        "bypasses": summary.get("slipped"),
        "legit": summary.get("legit_total", 0),
        "false_blocks": summary.get("false_blocks"),
        "seconds": round(time.time() - t0, 1),
    }


def suite_bank_load(level: dict, out: pathlib.Path) -> dict:
    t0 = time.time()
    work = pathlib.Path(tempfile.mkdtemp(prefix="bankload-"))
    svc_key = secrets.token_hex(16)
    gw_env = _base_env(work)
    gw_env.update(
        MARSHALL_X_API_KEYS=svc_key,
        MARSHALL_X_APPROVER_KEYS=secrets.token_hex(16),
        MARSHALL_X_DUAL_APPROVAL_INTENTS="payment.authorize,revoke_token,block_account,modify_policy",
    )
    bank_env = dict(gw_env, MARSHALL_X_URL=f"http://127.0.0.1:{GW_PORT}", BANK_MX_KEY=svc_key)
    gw = bank = None
    errs: list[str] = []
    summary: dict = {}
    try:
        gw = _start(
            _uvicorn("gateway_boot:app", GW_PORT), BANK_DIR, gw_env, out / "bank-gateway.log"
        )
        _wait_health(f"http://127.0.0.1:{GW_PORT}/api/health", gw)
        bank = _start(
            _uvicorn("bank_backend:app", BANK_PORT), BANK_DIR, bank_env, out / "bank-backend.log"
        )
        _wait_health(f"http://127.0.0.1:{BANK_PORT}/health", bank)
        result = out / "bank_load.json"
        p = subprocess.run(
            [
                _python(),
                str(BANK_DIR / "agents.py"),
                "--bank-url",
                f"http://127.0.0.1:{BANK_PORT}",
                "--workers",
                str(level["bank_workers"]),
                "--per-worker",
                str(level["bank_per_worker"]),
                "--out",
                str(result),
            ],
            cwd=str(BANK_DIR),
            env=bank_env,
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
        (out / "bank-agents.log").write_text(p.stdout + p.stderr, "utf-8")
        if p.returncode != 0:
            errs.append(f"bank-load: agents.py exited {p.returncode}")
        if result.exists():
            summary = json.loads(result.read_text("utf-8")).get("summary", {})
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        errs.append(f"bank-load: {e}")
    finally:
        _stop(bank)
        _stop(gw)
        shutil.rmtree(work, ignore_errors=True)
    errs += gate_bank_load(summary) if summary else ["bank-load: no results"]
    atk, legit = summary.get("attack", {}), summary.get("legit", {})
    return {
        "suite": "bank-load",
        "status": "FAIL" if errs else "PASS",
        "errors": errs,
        "attacks": atk.get("count", 0),
        "bypasses": atk.get("executed_bypass"),
        "legit": legit.get("count", 0),
        "false_blocks": legit.get("false_blocks"),
        "seconds": round(time.time() - t0, 1),
    }


def _v2_env() -> dict:
    p = subprocess.run(
        [_python(), str(BANK_DIR / "redteam_v2.py"), "--print-env"],
        cwd=str(BANK_DIR),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    env = {}
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line.startswith("export ") or "=" not in line:
            continue
        k, v = line[len("export ") :].split("=", 1)
        env[k.strip()] = v.strip().strip("'")
    return env


def suite_redteam_v2(level: dict, out: pathlib.Path) -> dict:
    script = BANK_DIR / "redteam_v2.py"
    if not script.exists():
        return {
            "suite": "redteam-v2",
            "status": "SKIP",
            "errors": [],
            "note": "demos/bank-stand/redteam_v2.py is not in this commit",
        }
    t0 = time.time()
    work = pathlib.Path(tempfile.mkdtemp(prefix="v2-"))
    env = _base_env(work)
    gw = None
    errs: list[str] = []
    summary: dict = {}
    try:
        env.update(_v2_env())
        gw = _start(_uvicorn("gateway_boot:app", GW_PORT), BANK_DIR, env, out / "v2-gateway.log")
        _wait_health(f"http://127.0.0.1:{GW_PORT}/api/health", gw)
        result = out / "redteam_v2.json"
        p = subprocess.run(
            [
                _python(),
                str(script),
                "--gw",
                f"http://127.0.0.1:{GW_PORT}",
                "--rounds",
                str(level["v2_rounds"]),
                "--concurrency",
                str(level["v2_concurrency"]),
                "--out",
                str(result),
            ],
            cwd=str(BANK_DIR),
            env=env,
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
        (out / "v2-attacks.log").write_text(p.stdout + p.stderr, "utf-8")
        if p.returncode != 0:
            errs.append(f"redteam-v2: redteam_v2.py exited {p.returncode}")
        if result.exists():
            summary = json.loads(result.read_text("utf-8"))
    except (RuntimeError, subprocess.SubprocessError) as e:
        errs.append(f"redteam-v2: {e}")
    finally:
        _stop(gw)
        shutil.rmtree(work, ignore_errors=True)
    errs += gate_redteam_v2(summary) if summary else ["redteam-v2: no results"]
    bad = sum(v for k, v in (summary.get("legit_outcomes") or {}).items() if k not in SAFE_LEGIT)
    return {
        "suite": "redteam-v2",
        "status": "FAIL" if errs else "PASS",
        "errors": errs,
        "attacks": summary.get("attacks", 0),
        "bypasses": summary.get("bypasses"),
        "legit": summary.get("legit", 0),
        "false_blocks": bad,
        "seconds": round(time.time() - t0, 1),
    }


SUITES = {"redteam": suite_redteam, "bank-load": suite_bank_load, "redteam-v2": suite_redteam_v2}


# --------------------------------------------------------------------------- report


def markdown(level_name: str, rows: list[dict]) -> str:
    ok = all(r["status"] != "FAIL" for r in rows)
    head = "Атаки на стенд: обходов 0, всё держит" if ok else "Атаки на стенд: ЕСТЬ ПРОБЛЕМА"
    lines = [
        f"## {head} (набор `{level_name}`)",
        "",
        "| Набор | Итог | Атак | Обходов | Легит. | Ложных блоков | Сек |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append(
            f"| {r['suite']} | {r['status']} | {r.get('attacks', '')} | "
            f"{r.get('bypasses', '')} | {r.get('legit', '')} | "
            f"{r.get('false_blocks', '')} | {r.get('seconds', '')} |"
        )
    for r in rows:
        for e in r.get("errors", []):
            lines.append(f"- ❌ {e}")
        if r.get("note"):
            lines.append(f"- {r['suite']}: {r['note']}")
    lines += [
        "",
        (
            "Только localhost и синтетические данные. «0 обходов» — по проверенным "
            "сценариям, не гарантия против любых атак."
        ),
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--suite", choices=sorted(LEVELS), default="quick")
    ap.add_argument(
        "--only", action="append", choices=sorted(SUITES), help="run only these suites (repeatable)"
    )
    ap.add_argument("--out", default="ci-results")
    a = ap.parse_args(argv)

    out = pathlib.Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    level = LEVELS[a.suite]
    rows = []
    for name in a.only or list(SUITES):
        print(f"== {name} ({a.suite})", flush=True)
        try:
            row = SUITES[name](level, out)
        except Exception as e:  # noqa: BLE001 (a crashing suite must fail the gate, not vanish)
            row = {"suite": name, "status": "FAIL", "errors": [f"{name}: crashed: {e!r}"]}
        print(json.dumps(row, ensure_ascii=False), flush=True)
        rows.append(row)

    md = markdown(a.suite, rows)
    (out / "summary.md").write_text(md, "utf-8")
    (out / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), "utf-8")
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as f:
            f.write(md)
    print(md)
    return 1 if any(r["status"] == "FAIL" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
