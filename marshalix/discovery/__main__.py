"""Command line: ``python -m marshalix.discovery --proxy-log proxy.jsonl --code ./export``."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

from marshalix.discovery.inventory import build_inventory, load_registry
from marshalix.discovery.report import to_markdown


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="marshalix.discovery", description="Inventory AI agents from exported files.")
    p.add_argument("--proxy-log", type=Path, action="append", default=[], help="JSONL, CSV or Squid log; repeatable")
    p.add_argument("--saas-audit", type=Path, action="append", default=[],
                   help="Entra ID, Okta or CloudTrail JSON export, or a folder of them; repeatable")
    p.add_argument("--endpoint-log", type=Path, action="append", default=[],
                   help="EDR or osquery export of process connections, JSONL or CSV; repeatable")
    p.add_argument("--code", type=Path, action="append", default=[], help="exported source folder; repeatable")
    p.add_argument("--registry", type=Path, help="YAML list of agents you already know")
    p.add_argument("--pseudonymize", action="store_true",
                   help="replace accounts and IPs; set MARSHALIX_DISCOVERY_KEY to compare runs")
    p.add_argument("--json", type=Path, help="also write the full inventory here")
    args = p.parse_args(argv)
    if not (args.proxy_log or args.saas_audit or args.code or args.endpoint_log):
        p.error("give at least one --proxy-log, --saas-audit, --endpoint-log or --code")
    key = None
    if args.pseudonymize:
        key = os.environ.get("MARSHALIX_DISCOVERY_KEY", "").encode() or secrets.token_bytes(32)
    try:
        registry = load_registry(args.registry) if args.registry else None
        inv = build_inventory(args.proxy_log, args.code, registry, key, saas_audits=args.saas_audit,
                              endpoint_logs=args.endpoint_log)
        if args.json:
            args.json.write_text(inv.model_dump_json(indent=2), encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(to_markdown(inv))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
