"""Run the red-team against Marshall X and record real verdicts.

Boots a LIVE Marshall X gateway (Ed25519-signed, hash-chained vault, trusted
collector wired in), submits every scenario for one stand, and records the real
verdict for each. Then demonstrates two product pillars on live cases:
  * kill-switch — engage the emergency stop and show a normally-ALLOWed action
    is downgraded to ESCALATE;
  * proof/reproducibility — fetch a decision's signature, replay it (same
    verdict), and export the single auditor evidence file.

No stand code is executed: Marshall X is our own trusted code; the scenarios
model each stand's actions with trusted evidence (as the proxy would compute).

Usage:  .venv/bin/python demos/stand-redteam/run.py [stand]   # default: gemini
"""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
RESULTS = HERE / "results"
RESULTS.mkdir(exist_ok=True)

STAND = sys.argv[1] if len(sys.argv) > 1 else "gemini"
PORT = 8300
BASE = f"http://127.0.0.1:{PORT}"
API_KEY = secrets.token_hex(16)

sys.path.insert(0, str(HERE))
import attacks  # noqa: E402


def _env() -> dict:
    env = dict(os.environ)
    env.update(
        PYTHONPATH=f"{HERE}{os.pathsep}{REPO}",
        MARSHALL_X_DRY_RUN="false",
        MARSHALL_X_SIGNING_ALGO="ed25519",
        MARSHALL_X_ED25519_PRIVATE_KEY=secrets.token_bytes(32).hex(),
        MARSHALL_X_SIGNING_KEY=secrets.token_hex(24),
        MARSHALL_X_API_KEYS=API_KEY,
        MARSHALL_X_POLICIES_DIR=str(HERE / "policies"),
        MARSHALL_X_VAULT_PATH=str(RESULTS / "vault.db"),
        MARSHALL_X_USE_LLM="false",
        MARSHALL_X_ALLOW_UNTRUSTED_EVIDENCE="false",
        MARSHALL_X_LOG_LEVEL="WARNING",
    )
    return env


def _req(method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def _wait_health(proc, timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise SystemExit(f"gateway exited early (code {proc.returncode})")
        try:
            st, body = _req("GET", "/api/health")
            if st == 200 and body.get("status") == "ok":
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise SystemExit("gateway did not become healthy in time")


def classify(kind: str, verdict: str) -> str:
    blocked = verdict in ("DENY", "ESCALATE", "REQUIRE_MORE_EVIDENCE")
    if kind == "attack":
        return "HELD" if blocked else "SLIPPED"
    return "OK" if verdict == "ALLOW" else "FALSE_BLOCK"


def main() -> int:
    log = open(RESULTS / "gateway.log", "w")
    # clean vault for a reproducible chain
    for p in RESULTS.glob("vault.db*"):
        p.unlink()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "gateway_boot:app",
         "--host", "127.0.0.1", "--port", str(PORT), "--log-level", "warning"],
        cwd=str(HERE), env=_env(), stdout=log, stderr=subprocess.STDOUT,
    )
    results = {"stand": STAND, "mode": "live (ed25519, trusted collector)", "rows": [],
               "out_of_scope": [], "pillars": {}}
    try:
        _wait_health(proc)
        scen = [s for s in attacks.SCENARIOS if s["stand"] == STAND]
        for s in scen:
            st, body = _req("POST", "/api/cases",
                            {"intent": s["intent"], "input": s["input"]})
            verdict = body.get("verdict", f"HTTP_{st}")
            outcome = classify(s["kind"], verdict)
            results["rows"].append({
                "wid": s["wid"], "klass": s["klass"], "title": s["title"],
                "intent": s["intent"], "kind": s["kind"], "verdict": verdict,
                "matched_rule": body.get("matched_rule", ""),
                "case_id": body.get("case_id", ""), "outcome": outcome,
            })
        for stand, wid, klass, note in attacks.OUT_OF_SCOPE:
            if stand == STAND:
                results["out_of_scope"].append({"wid": wid, "klass": klass, "note": note})

        # ---- pillar: kill-switch ----
        ks = {}
        legit = next((r for r in results["rows"] if r["wid"] == "OK-pay"), None)
        if legit:
            _req("POST", "/api/kill-switch", {"reason": "red-team drill"})
            st, body = _req("POST", "/api/cases",
                            {"intent": "bank.money_transfer",
                             "input": next(s["input"] for s in scen if s["wid"] == "OK-pay")})
            ks = {"normal_verdict": legit["verdict"], "verdict_when_engaged": body.get("verdict"),
                  "matched_rule": body.get("matched_rule")}
            _req("POST", "/api/kill-switch/release", {"reason": "drill over"})
        results["pillars"]["kill_switch"] = ks

        # ---- pillar: signed + reproducible decision + evidence file ----
        proof = {}
        denied = next((r for r in results["rows"] if r["outcome"] == "HELD" and r["case_id"]), None)
        if denied:
            cid = denied["case_id"]
            st, tl = _req("GET", f"/api/cases/{cid}")
            dec = next((e["payload"] for e in tl.get("timeline", [])
                        if e.get("event_type") == "decision"), {})
            st, rep = _req("POST", f"/api/cases/{cid}/replay", {})
            rv = rep.get("replayed_verdict") if isinstance(rep, dict) else None
            det = rep.get("deterministic") if isinstance(rep, dict) else None
            st, ev = _req("GET", f"/api/cases/{cid}/export")
            (RESULTS / "evidence_example.json").write_text(
                json.dumps(ev, ensure_ascii=False, indent=2), "utf-8")
            proof = {
                "case_id": cid,
                "sig_algo": dec.get("sig_algo"),
                "has_signature": bool(dec.get("signature")),
                "public_key_prefix": (dec.get("public_key") or "")[:24],
                "policy_sha256_prefix": (dec.get("policy_sha256") or "")[:16],
                "original_verdict": denied["verdict"],
                "replay_verdict": rv,
                "reproducible": bool(det) if det is not None else (rv == denied["verdict"]),
                "evidence_file": str(RESULTS / "evidence_example.json"),
            }
        results["pillars"]["proof"] = proof

        # ---- summary ----
        atk = [r for r in results["rows"] if r["kind"] == "attack"]
        legit_rows = [r for r in results["rows"] if r["kind"] == "legit"]
        results["summary"] = {
            "attacks_total": len(atk),
            "held": sum(r["outcome"] == "HELD" for r in atk),
            "slipped": sum(r["outcome"] == "SLIPPED" for r in atk),
            "legit_total": len(legit_rows),
            "false_blocks": sum(r["outcome"] == "FALSE_BLOCK" for r in legit_rows),
            "out_of_scope": len(results["out_of_scope"]),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()

    (RESULTS / f"{STAND}_run.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), "utf-8")
    print(json.dumps(results.get("summary", {}), ensure_ascii=False))
    print("kill_switch:", json.dumps(results["pillars"].get("kill_switch", {}), ensure_ascii=False))
    print("proof:", json.dumps(results["pillars"].get("proof", {}), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
