"""Запуск эстафеты моделей: python3 tools/relay/relay.py [--budget grok=3000000] [--push]

Ключи берутся из окружения (XAI_API_KEY, DEEPSEEK_API_KEY, GEMINI_API_KEY) или
спрашиваются скрытым вводом. Enter = модель пропускается. Ключи никуда не пишутся.
Работа идёт в отдельной ветке relay/<время>; в main ничего не сливается.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import os
import pathlib
import sys

if sys.version_info < (3, 11):  # noqa: UP036 — скрипт запускают вне проекта
    sys.exit("Нужен Python 3.11 или новее (python3 --version). На маке: brew install python")

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import relay_core as rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Эстафета Grok / DeepSeek / Gemini по HANDOFF.md")
    ap.add_argument("--config", default=str(HERE / "relay.toml"))
    ap.add_argument("--budget", action="append", default=[], metavar="МОДЕЛЬ=ТОКЕНЫ",
                    help="бюджет модели в токенах, например grok=3000000")
    ap.add_argument("--start", help="с какой модели начать (по умолчанию первая с запасом)")
    ap.add_argument("--max-steps", type=int, help="предел шагов за запуск")
    ap.add_argument("--push", action="store_true", help="пушить ветку relay/* после вех")
    ap.add_argument("--new-branch", action="store_true",
                    help="начать новую ветку relay/*, а не продолжать последнюю")
    ap.add_argument("--status", action="store_true", help="показать расход и выйти")
    ap.add_argument("--reset-usage", action="store_true", help="обнулить счётчики расхода")
    args = ap.parse_args(argv)

    try:
        cfg = rc.load_config(pathlib.Path(args.config), rc.parse_budget_args(args.budget))
    except (rc.ConfigError, OSError, KeyError) as e:
        print(f"Ошибка настроек: {e}")
        return 5
    if args.max_steps:
        cfg.max_steps = args.max_steps

    repo = rc.Repo(pathlib.Path(rc.Repo(HERE).git("rev-parse", "--show-toplevel")))
    ledger = rc.Ledger(repo.root / ".relay" / "usage.json")
    if args.reset_usage:
        ledger.reset()
        print("Счётчики расхода обнулены.")
    if args.status or args.reset_usage:
        for name in cfg.order:
            m = cfg.models[name]
            print(f"{name:9} {ledger.used(name):>12,} / {m.budget_tokens:,} токенов "
                  f"({rc.fraction(ledger, m):.1%})")
        return 0

    dirty = repo.dirty()
    if dirty:
        print("В репозитории есть незакоммиченные изменения — эстафета их не тронет, "
              "но и стартовать поверх не будет:\n  " + "\n  ".join(dirty[:10]))
        return 5

    clients: dict[str, rc.ModelClient] = {}
    for name in cfg.order:
        m = cfg.models[name]
        key = os.environ.get(m.env) or getpass.getpass(f"{name} ключ ({m.env}), Enter = пропуск: ")
        if key.strip():
            clients[name] = rc.ModelClient(m, key.strip())
    if not clients:
        print("Нет ни одного ключа — нечего запускать.")
        return 4
    if args.start and args.start not in clients:
        print(f"--start {args.start}: для этой модели нет ключа.")
        return 5

    if not repo.branch().startswith("relay/"):
        last = repo.git("for-each-ref", "--sort=-committerdate", "--count=1",
                        "--format=%(refname:short)", "refs/heads/relay/")
        if last and not args.new_branch:
            repo.git("switch", "-q", last)
            print(f"Продолжаю в ветке {last} (main не трогаю).")
        else:
            name = "relay/" + dt.datetime.now(dt.UTC).strftime("%Y%m%d-%H%M")
            repo.git("switch", "-q", "-c", name)
            print(f"Работаю в новой ветке {name} (main не трогаю).")

    outcome = rc.Relay(cfg, repo, ledger, clients, push=args.push).run(args.start)
    print(f"\nИтог: {outcome.status} — {outcome.message}")
    print(f"Ветка: {repo.branch()}. Расход: python3 tools/relay/relay.py --status")
    return outcome.exit_code


if __name__ == "__main__":
    sys.exit(main())
