"""CLI: python -m agentguard {demo,verify,evidence} ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .governor import Policy
from .models import Event
from .pipeline import AgentGuard
from .vault import Vault

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY = ROOT / "policies" / "bank-default.json"
DEFAULT_SCENARIOS = ROOT / "scenarios" / "demo.json"
DEFAULT_VAULT = Path("vault") / "audit.jsonl"


def cmd_demo(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if args.fresh and vault_path.exists():
        vault_path.unlink()
    guard = AgentGuard(Policy.load(args.policy), Vault(vault_path))
    scenarios = json.loads(Path(args.scenarios).read_text(encoding="utf-8"))
    for sc in scenarios:
        rec = guard.handle(Event(**sc["event"]))
        b = rec["body"]
        p, d, x = b["debate"]["proposal"], b["decision"], b["execution"]
        print(f"\n#{rec['seq']} {sc['title']}")
        print(f"  proposal : {p['agent']} -> {p['action']}({p['target']}) conf={p['confidence']}")
        for c in b["debate"]["critiques"]:
            print(f"  review   : {c['agent']}: {'support' if c['supports'] else 'OBJECT'} - {c['reason']}")
        print(f"  governor : {d['verdict']}  [{', '.join(d['rules_fired'])}]  {'; '.join(d['reasons'])}")
        print(f"  execution: {x['detail']}")
        print(f"  vault    : hash={rec['hash'][:16]}... prev={rec['prev_hash'][:16]}...")
    ok, msg = guard.vault.verify()
    print(f"\nVault {vault_path}: {msg}")
    return 0 if ok else 1


def cmd_verify(args: argparse.Namespace) -> int:
    ok, msg = Vault(args.vault).verify()
    print(("OK: " if ok else "TAMPERED: ") + msg)
    return 0 if ok else 1


def cmd_evidence(args: argparse.Namespace) -> int:
    pack = Vault(args.vault).evidence_pack(args.seq)
    text = json.dumps(pack, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"evidence pack for record {args.seq} written to {args.out}")
    else:
        print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentguard", description="Runtime governance for AI agents (MVP)")
    ap.add_argument("--vault", default=str(DEFAULT_VAULT), help="audit log path (JSONL)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="run demo scenarios through Debate -> Governor -> Execution -> Vault")
    d.add_argument("--policy", default=str(DEFAULT_POLICY))
    d.add_argument("--scenarios", default=str(DEFAULT_SCENARIOS))
    d.add_argument("--fresh", action="store_true", help="start with an empty vault")
    d.set_defaults(fn=cmd_demo)

    v = sub.add_parser("verify", help="verify the vault hash chain")
    v.set_defaults(fn=cmd_verify)

    e = sub.add_parser("evidence", help="export an evidence pack for one decision")
    e.add_argument("seq", type=int)
    e.add_argument("--out")
    e.set_defaults(fn=cmd_evidence)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
