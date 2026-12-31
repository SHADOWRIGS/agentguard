"""MCP-прокси: ставится между чатом (LibreChat) и любым MCP-сервером.

Запуск вместо исходного сервера:
    python -m marshall_x_guard.mcp_proxy --server telegram --risk medium -- npx some-mcp-server

Прокси пропускает все сообщения JSON-RPC как есть, но перехватывает
`tools/call`: спрашивает Marshall X Guard и
  allow   → передаёт вызов серверу,
  confirm → ждёт, пока человек нажмёт кнопку (ссылка уходит в ответ),
  deny    → сразу возвращает понятное объяснение, сервер вызов не видит.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from typing import Any, Callable

import httpx

Evaluator = Callable[[dict[str, Any]], dict[str, Any]]
Poller = Callable[[str], dict[str, Any]]


class GuardClient:
    def __init__(self, base_url: str, token: str = "", timeout: float = 10.0):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.http = httpx.Client(base_url=base_url, headers=headers, timeout=timeout)
        self.base_url = base_url.rstrip("/")

    def evaluate(self, payload: dict[str, Any]) -> dict[str, Any]:
        r = self.http.post("/v1/evaluate", json=payload)
        r.raise_for_status()
        return r.json()

    def approval(self, approval_id: str) -> dict[str, Any]:
        r = self.http.get(f"/v1/approvals/{approval_id}")
        r.raise_for_status()
        return r.json()


def _tool_error(msg_id: Any, text: str) -> dict[str, Any]:
    # По спецификации MCP ошибка инструмента — это обычный результат с isError,
    # чтобы модель прочитала объяснение и пересказала его человеку.
    return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Interceptor:
    def __init__(
        self, server: str, user_id: str, risk: str, evaluate: Evaluator, poll: Poller,
        public_url: str = "", wait_seconds: float = 0, poll_interval: float = 1.5,
        action_classes: dict[str, str] | None = None, sleep: Callable[[float], None] = time.sleep,
        label: str | None = None, path_args: dict[str, list[str]] | None = None,
    ):
        self.label = label
        self.server, self.user_id, self.risk = server, user_id, risk
        self.evaluate, self.poll = evaluate, poll
        self.public_url = public_url.rstrip("/")
        self.wait_seconds, self.poll_interval = wait_seconds, poll_interval
        self.action_classes = action_classes or {}
        self.path_args = path_args or {}
        self.sleep = sleep

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Возвращает ответ клиенту, если вызов НЕ надо передавать серверу; иначе None."""
        if message.get("method") != "tools/call":
            return None
        params = message.get("params") or {}
        tool = str(params.get("name", ""))
        payload = {
            "user_id": self.user_id, "server": self.server, "tool": tool,
            "arguments": params.get("arguments") or {}, "server_risk": self.risk,
            "action_class": self.action_classes.get(tool), "server_label": self.label,
            "path_args": list(self.path_args.get(tool, [])),
        }
        try:
            verdict = self.evaluate(payload)
        except Exception as exc:  # Guard недоступен → безопаснее не выполнять
            return _tool_error(message.get("id"), f"Защита Marshall X недоступна ({exc.__class__.__name__}), действие не выполнено.")
        decision = verdict.get("decision")
        if decision == "allow":
            return None
        if decision == "deny":
            return _tool_error(message.get("id"), verdict.get("explanation", "Действие запрещено."))
        approval_id = verdict.get("approval_id")
        link = f"{self.public_url}{verdict.get('confirm_url', '')}" if self.public_url else verdict.get("confirm_url", "")
        tg = " Кнопки «Разрешить / Запретить» также отправлены ему в Telegram." if verdict.get("telegram") else ""
        notice = (f"{verdict.get('explanation', '')}\nНужно подтверждение человека. Покажи ему эту ссылку: {link}\n"
                  f"{tg}Когда он нажмёт «Разрешить» и напишет «готово», повтори это же действие с теми же данными.")
        if self.wait_seconds <= 0:
            # Режим по умолчанию: сразу вернуть ссылку в чат — человек видит её и нажимает.
            return _tool_error(message.get("id"), notice)
        deadline = time.monotonic() + self.wait_seconds
        print(f"[marshall-x-guard] {notice}", file=sys.stderr, flush=True)
        while time.monotonic() < deadline:
            status = self.poll(approval_id).get("status")
            if status == "approved":
                return None
            if status in ("denied", "expired"):
                return _tool_error(message.get("id"), "Вы не разрешили это действие — я его не выполнил.")
            self.sleep(self.poll_interval)
        return _tool_error(message.get("id"), notice)


def run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Marshall X Guard MCP proxy")
    ap.add_argument("--server", required=True, help="имя сервера из каталога")
    ap.add_argument("--risk", default="unverified")
    ap.add_argument("--user", default=os.environ.get("MARSHALL_X_USER_ID", "local"))
    ap.add_argument("--guard-url", default=os.environ.get("MARSHALL_X_GUARD_URL", "http://localhost:8787"))
    ap.add_argument("--public-url", default=os.environ.get("MARSHALL_X_GUARD_PUBLIC_URL", ""))
    ap.add_argument("--actions", default="", help="JSON {tool: action_class} из каталога")
    ap.add_argument("--paths", default="", help="JSON {tool: [аргументы-пути]} из каталога")
    ap.add_argument("--label", default=None, help="понятное имя инструмента для объяснений")
    ap.add_argument("--wait", type=float, default=float(os.environ.get("MARSHALL_X_GUARD_WAIT", "0")),
                    help="сколько секунд ждать решения (0 = сразу вернуть ссылку в чат)")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        ap.error("укажите команду MCP-сервера после --")

    client = GuardClient(args.guard_url, os.environ.get("MARSHALL_X_GUARD_TOKEN", ""))
    interceptor = Interceptor(
        args.server, args.user, args.risk, client.evaluate, client.approval,
        public_url=args.public_url, action_classes=json.loads(args.actions) if args.actions else None,
        label=args.label, wait_seconds=args.wait, path_args=json.loads(args.paths) if args.paths else None,
    )
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    out_lock = threading.Lock()

    def emit(obj: dict[str, Any] | str) -> None:
        line = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
        with out_lock:
            sys.stdout.write(line.rstrip("\n") + "\n")
            sys.stdout.flush()

    def pump_server() -> None:
        assert child.stdout is not None
        for line in child.stdout:
            emit(line)

    threading.Thread(target=pump_server, daemon=True).start()
    assert child.stdin is not None
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            child.stdin.write(line)
            child.stdin.flush()
            continue
        reply = interceptor.handle(message) if isinstance(message, dict) else None
        if reply is not None:
            emit(reply)
        else:
            child.stdin.write(line if line.endswith("\n") else line + "\n")
            child.stdin.flush()
    child.stdin.close()
    return child.wait()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
