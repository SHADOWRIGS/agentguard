"""Command line: ``python -m marshall_x.discovery --proxy-log proxy.jsonl --code ./export``."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

from marshall_x.discovery.card import (
    check_cards,
    load_cards,
    parse_permitted,
    read_vault,
    used_intents,
)
from marshall_x.discovery.card import to_markdown as cards_markdown
from marshall_x.discovery.inventory import build_inventory, load_registry
from marshall_x.discovery.report import _cell as cell
from marshall_x.discovery.report import to_markdown
from marshall_x.discovery.signatures import load_signatures


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="marshall_x.discovery", description="Inventory AI agents from exported files.")
    p.add_argument("--proxy-log", type=Path, action="append", default=[], help="JSONL, CSV or Squid log; repeatable")
    p.add_argument("--saas-audit", type=Path, action="append", default=[],
                   help="Entra ID, Okta or CloudTrail JSON export, or a folder of them; repeatable")
    p.add_argument("--endpoint-log", type=Path, action="append", default=[],
                   help="EDR or osquery export of process connections, JSONL or CSV; repeatable")
    p.add_argument("--code", type=Path, action="append", default=[], help="exported source folder; repeatable")
    p.add_argument("--registry", type=Path, help="YAML list of agents you already know")
    p.add_argument("--signatures", type=Path, action="append", default=[],
                   help="your own additions to signatures.yaml (hosts, packages, programs); repeatable")
    p.add_argument("--pseudonymize", action="store_true",
                   help="replace accounts and IPs; set MARSHALL_X_DISCOVERY_KEY to compare runs")
    p.add_argument("--json", type=Path, help="also write the full inventory here")
    p.add_argument("--cards", type=Path, help="YAML Agent Cards to compare with what was found")
    p.add_argument("--vault", type=Path, help="vault file to count the intents agents used (read only)")
    p.add_argument("--permitted-intents", default=os.environ.get("MARSHALL_X_AGENT_INTENTS"),
                   help="gateway allowlist, same format as MARSHALL_X_AGENT_INTENTS (default: that variable)")
    p.add_argument("--cards-json", type=Path, help="also write the card check here")
    args = p.parse_args(argv)
    has_input = args.proxy_log or args.saas_audit or args.code or args.endpoint_log
    if not (has_input or args.cards):
        p.error("give at least one --proxy-log, --saas-audit, --endpoint-log, --code or --cards")
    key = None
    if args.pseudonymize:
        key = os.environ.get("MARSHALL_X_DISCOVERY_KEY", "").encode() or secrets.token_bytes(32)
    try:
        registry = load_registry(args.registry) if args.registry else None
        inv = None
        if has_input:
            sigs = load_signatures(*args.signatures) if args.signatures else None
            inv = build_inventory(args.proxy_log, args.code, registry, key, signatures=sigs,
                                  saas_audits=args.saas_audit, endpoint_logs=args.endpoint_log)
            if args.json:
                args.json.write_text(inv.model_dump_json(indent=2), encoding="utf-8")
        cards = None
        if args.cards:
            permitted = None if args.permitted_intents is None else parse_permitted(args.permitted_intents)
            used = used_intents(read_vault(args.vault)) if args.vault else None
            cards = check_cards(load_cards(args.cards), inv, permitted, used)
            if args.cards_json:
                args.cards_json.write_text(cards.model_dump_json(indent=2), encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if inv is not None:
        print(to_markdown(inv))
    if cards is not None:
        print(cards_markdown(cards, cell))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
