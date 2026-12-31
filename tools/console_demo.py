"""Build a stand-alone copy of the console with recorded sample data.

Runs the invented Northwind Bank requests through the real gateway in trial mode and saves what
its API answered, including what each waiting request turns into after a person allows it, denies
it or presses the emergency stop. The page then replays those answers without a server.

    python -m tools.console_demo OUT_DIR [--inventory agents.json]

The output is a sample, not evidence. Do not commit it.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import tempfile
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "marshall_x" / "console" / "static"
AGENTS = {
    "IAM · sessions": "iam-responder", "Accounts": "account-guard", "Payments": "payments-bot",
    "Data export": "report-bot", "API limits": "support-ops",
}
VIEWER, APPROVER = {"X-API-Key": "sample-agent"}, {"X-API-Key": "sample-approver"}


def record(inventory: Path | None) -> dict:
    work = Path(tempfile.mkdtemp())
    os.environ |= {
        "MARSHALL_X_VAULT_PATH": str(work / "vault.db"), "MARSHALL_X_DRY_RUN": "true",
        "MARSHALL_X_USE_LLM": "false", "MARSHALL_X_SIGNING_ALGO": "ed25519",
        "MARSHALL_X_SIGNING_KEY": os.urandom(32).hex(),
        "MARSHALL_X_API_KEYS": "sample-agent,sample-approver", "MARSHALL_X_APPROVER_KEYS": "sample-approver",
        "MARSHALL_X_AGENT_KEYS": ",".join(f"{a}:sample" for a in AGENTS.values()),
        "MARSHALL_X_INVENTORY_PATH": str(inventory or ""),
    }
    from fastapi.testclient import TestClient

    from marshall_x.gateway import deps
    from marshall_x.gateway.app import app
    from sandbox.bank_demo import SCENARIOS

    client = TestClient(app)

    def get(path: str):
        answer = client.get(path, headers=APPROVER)
        answer.raise_for_status()
        return answer.json()

    def post(path: str, body: dict):
        client.post(path, json=body, headers=APPROVER).raise_for_status()

    deps.reset_all()
    try:
        for s in SCENARIOS:
            body, agent = json.dumps({"intent": s["intent"], "input": s["input"]}).encode(), AGENTS[s["target"]]
            signature = hmac.new(b"sample", body, hashlib.sha256).hexdigest()
            client.post("/api/cases", content=body, headers=VIEWER | {
                "Content-Type": "application/json", "X-Agent-Id": agent, "X-Agent-Signature": signature,
            }).raise_for_status()
        cases = get("/api/cases")
        data = {
            "cases": cases, "approvals": get("/api/approvals"), "inventory": get("/api/inventory"),
            "verify": get("/api/journal/verify"), "activity": get("/api/activity"), "policies": get("/api/policies"),
            "overview": get("/api/overview"),
            "timelines": {c["case_id"]: get(f"/api/cases/{c['case_id']}")["timeline"] for c in cases},
            "replays": {}, "outcomes": {},
        }
        for c in cases:
            answer = client.post(f"/api/cases/{c['case_id']}/replay", headers=APPROVER)
            answer.raise_for_status()
            data["replays"][c["case_id"]] = answer.json()

        # Each outcome starts from the same journal, so they do not affect one another.
        deps.reset_all()
        shutil.copytree(work, saved := Path(tempfile.mkdtemp()) / "vault")

        def outcome(case_id: str, path: str, body: dict) -> dict:
            deps.reset_all()
            shutil.copytree(saved, work, dirs_exist_ok=True)
            post(path, body)
            return {
                "summary": next(c for c in get("/api/cases") if c["case_id"] == case_id),
                "timeline": get(f"/api/cases/{case_id}")["timeline"],
            }

        for pending in data["approvals"]:
            case_id = pending["case_id"]
            data["outcomes"][case_id] = {
                "approve": outcome(case_id, f"/api/approvals/{case_id}", {"approved": True}),
                "refuse": outcome(case_id, f"/api/approvals/{case_id}", {"approved": False}),
                "stop": outcome(case_id, "/api/kill-switch", {}),
            }
        shutil.rmtree(saved.parent)
    finally:
        deps.reset_all()
        shutil.rmtree(work)
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--inventory", type=Path, help="JSON written by python -m marshall_x.discovery")
    args = parser.parse_args()
    data = json.dumps(record(args.inventory), ensure_ascii=False, separators=(",", ":"))
    shutil.copytree(STATIC, args.out / "console", dirs_exist_ok=True, ignore=shutil.ignore_patterns("index.html"))
    script = '<script src="console/console.js"></script>'
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    page = page.replace(script, '<script src="console/demo-data.js"></script>\n' + script)
    (args.out / "index.html").write_text(page, encoding="utf-8")
    (args.out / "console" / "demo-data.js").write_text(f"window.MARSHALL_DEMO = {data};\n", encoding="utf-8")


if __name__ == "__main__":
    main()
