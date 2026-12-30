"""Мост stdio ⇄ unix-сокет: MCP-сервер в отдельном контейнере, Guard — как раньше.

LibreChat запускает MCP-серверы как процессы со stdio. Сервер с доступом к сети
(`fetch`) нельзя запускать внутри контейнера LibreChat: оттуда видны MongoDB,
Guard, LiteLLM и домашняя сеть. Поэтому:

  LibreChat ─► marshall-x-mcp-proxy (Guard) ─► marshall-x-sandbox-connect ─┐  общий том
                                                                   ▼  /run/marshall-x-sandbox/fetch.sock
  контейнер sandbox-fetch (сеть internal, без маршрута наружу) ◄───┘
     marshall-x-sandbox-serve ─► на каждое подключение — свой процесс mcp-server-fetch
                                 └─► весь HTTP только через marshall-x-egress (публичные адреса)

Сокет — файл на томе, а не TCP-порт: у контейнера-песочницы нет ни одной
сети, кроме изолированной сети до egress (или нет сети вовсе), и он не может
достучаться до LibreChat. У каждой песочницы СВОЙ том с сокетом
(/run/marshall-x-sandbox/<id>/<id>.sock): песочница не видит сокеты соседей и не
может позвать, например, `filesystem` в обход Guard. Guard стоит ДО моста,
поэтому каждый вызов по-прежнему проходит allow/confirm/deny.

Каждый человек — отдельно. Первой строкой мост передаёт, чей это сеанс:
`Marshall X-SANDBOX/1 user=<id>`. Песочница подставляет id вместо `{user}` в команду,
переменные окружения и папки (`--user-dir`), поэтому у каждого своя память и своя
рабочая папка. Нет строки, она длиннее предела или id не похож на id — сеанс
закрывается, сервер не запускается (fail closed).

Отдельный uid на человека (`--uid-range 20000-59999`). Мост тогда работает от root,
но только с CAP_CHOWN/SETUID/SETGID (без DAC_OVERRIDE — чужие папки 0700 он сам не
читает). Каждому человеку выдаётся свой uid: владелец его папки и есть запись
«человек → uid», отдельной таблицы нет. Процесс сервера запускается под этим uid,
без дополнительных групп, с umask 077 и рабочей папкой = папкой человека. Даже если
сервер файлов обманут (ссылка, ошибка в проверке путей), ядро не даст процессу Алисы
открыть /workspace/bob, а /proc чужих процессов ему тоже закрыт.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path

MAX_SESSIONS = 16
HELLO = b"Marshall X-SANDBOX/1 user="
HELLO_TIMEOUT = 5.0
MAX_HELLO = 128
# id человека: только буквы, цифры, «_» и «-» — его нельзя превратить в путь («..», «/»).
USER_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PLACEHOLDER = "{user}"
UID_MIN_ALLOWED = 1000      # системные uid и root — никогда
UID_MAX_ALLOWED = 2**31 - 2


def parse_uid_range(text: str) -> tuple[int, int]:
    """«20000-59999» → (20000, 59999). Ни root, ни системных uid, ни пустого диапазона."""
    lo_s, sep, hi_s = text.partition("-")
    if not sep or not lo_s.isdigit() or not hi_s.isdigit():
        raise ValueError(f"--uid-range ожидает «ОТ-ДО», например 20000-59999: {text}")
    lo, hi = int(lo_s), int(hi_s)
    if not UID_MIN_ALLOWED <= lo < hi <= UID_MAX_ALLOWED:
        raise ValueError(f"--uid-range должен быть внутри {UID_MIN_ALLOWED}-{UID_MAX_ALLOWED}: {text}")
    return lo, hi


def hello_line(user: str) -> bytes:
    if not USER_ID.match(user or ""):
        raise ValueError("bad user id")
    return HELLO + user.encode() + b"\n"


def parse_hello(line: bytes) -> str | None:
    """Возвращает id человека из первой строки сеанса или None, если строка не годится."""
    if not line.startswith(HELLO) or not line.endswith(b"\n") or len(line) > MAX_HELLO:
        return None
    try:
        user = line[len(HELLO):-1].decode("ascii")
    except UnicodeDecodeError:
        return None
    return user if USER_ID.match(user) else None


class SandboxServer:
    """Слушает unix-сокет; каждое подключение получает свой процесс `command`."""

    def __init__(self, socket_path: str | Path, command: list[str], max_sessions: int = MAX_SESSIONS,
                 mode: int = 0o660, user_dirs: list[str] | None = None, env: dict[str, str] | None = None,
                 uid_range: tuple[int, int] | None = None):
        if not command:
            raise ValueError("command is required")
        self.socket_path, self.command, self.mode = Path(socket_path), command, mode
        self.max_sessions = max_sessions
        self.user_dirs = list(user_dirs or [])
        self.env = dict(env or {})
        for template in self.user_dirs:
            if PLACEHOLDER not in template or not os.path.isabs(template):
                raise ValueError(f"--user-dir must be an absolute path with {PLACEHOLDER}: {template}")
        self.uid_range = uid_range
        if uid_range is not None:
            lo, hi = uid_range
            if not UID_MIN_ALLOWED <= lo < hi <= UID_MAX_ALLOWED:
                raise ValueError("bad uid range")
            if not self.user_dirs:
                raise ValueError("--uid-range needs --user-dir: the folder owner is the person's uid")
            if os.geteuid() != 0:
                raise ValueError("--uid-range needs root with CAP_SETUID/SETGID/CHOWN (see docker-compose)")
        self._given: dict[str, int] = {}   # выдано в этом запуске (до того, как папка появилась на диске)
        self.active = 0

    def _uid_owner(self, path: Path) -> int | None:
        """uid владельца папки человека; None — папки ещё нет. Ссылка или чужой владелец — ошибка."""
        try:
            st = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"{path} is not a directory")
        lo, hi = self.uid_range  # type: ignore[misc]
        if not lo <= st.st_uid <= hi:
            raise RuntimeError(f"{path} is owned by uid outside --uid-range")
        return st.st_uid

    def _uid_for(self, user: str) -> int:
        """Свой uid для человека: владелец его папки или следующий свободный (без повторов)."""
        lo, hi = self.uid_range  # type: ignore[misc]
        paths = [Path(t.replace(PLACEHOLDER, user)) for t in self.user_dirs]
        owners = {u for u in (self._uid_owner(p) for p in paths) if u is not None}
        if len(owners) > 1:
            raise RuntimeError("folders of one person belong to different uids")
        if owners:
            uid = owners.pop()
        elif user in self._given:
            uid = self._given[user]
        else:
            used = set(self._given.values())
            for template in self.user_dirs:
                parent = Path(template.split(PLACEHOLDER, 1)[0])
                if parent.is_dir():
                    with os.scandir(parent) as it:
                        for entry in it:
                            try:
                                u = entry.stat(follow_symlinks=False).st_uid
                            except OSError:
                                continue
                            if lo <= u <= hi:
                                used.add(u)
            uid = max(used) + 1 if used else lo
            if uid > hi:
                raise RuntimeError("--uid-range is exhausted")
        # один uid — один человек: тот же uid в чужой папке значит, что что-то не так
        for other, u in self._given.items():
            if u == uid and other != user:
                raise RuntimeError("uid already belongs to another person")
        self._given[user] = uid
        return uid

    def prepare(self, user: str) -> tuple[list[str], dict[str, str]]:
        """Команда и окружение для сеанса человека `user`; создаёт его папки (0700)."""
        if not USER_ID.match(user):
            raise ValueError("bad user id")
        uid = self._uid_for(user) if self.uid_range else None
        for template in self.user_dirs:
            path = Path(template.replace(PLACEHOLDER, user))
            created = not path.exists() and not path.is_symlink()
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.is_symlink() or not path.is_dir():
                raise RuntimeError(f"{path} is not a directory")
            if uid is not None and created:
                os.chown(path, uid, uid, follow_symlinks=False)
                os.chmod(path, 0o700)
            if uid is not None and path.lstat().st_uid != uid:
                raise RuntimeError(f"{path} belongs to another uid")
        command = [arg.replace(PLACEHOLDER, user) for arg in self.command]
        env = os.environ | {k: v.replace(PLACEHOLDER, user) for k, v in self.env.items()}
        return command, env

    def spawn_options(self, user: str) -> dict:
        """Как запускать процесс человека: его папка — рабочая; при --uid-range — его uid."""
        opts: dict = {}
        if self.user_dirs:
            # относительные пути сервер файлов и Guard считают от папки человека — пусть и cwd совпадает
            opts["cwd"] = self.user_dirs[0].replace(PLACEHOLDER, user)
        if self.uid_range:
            uid = self._given[user]
            opts.update(user=uid, group=uid, extra_groups=[], umask=0o077)
        return opts

    async def start(self) -> asyncio.base_events.Server:
        path = self.socket_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise RuntimeError(f"{path} exists and is not a socket")
            path.unlink()
        server = await asyncio.start_unix_server(self._session, path=str(path))
        os.chmod(path, self.mode)
        return server

    async def _session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.active >= self.max_sessions:
            writer.close()
            return
        self.active += 1
        proc = None
        try:
            try:
                first = await asyncio.wait_for(reader.readuntil(b"\n"), HELLO_TIMEOUT)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                    ConnectionError, OSError):
                return
            user = parse_hello(first)
            if user is None:
                return  # без «чей сеанс» сервер не запускаем
            try:
                command, env = self.prepare(user)
            except (OSError, RuntimeError, ValueError) as exc:
                print(f"[marshall-x-sandbox] сеанс отклонён: {exc.__class__.__name__}", file=sys.stderr, flush=True)
                return
            try:
                proc = await asyncio.create_subprocess_exec(
                    *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, env=env,
                    **self.spawn_options(user))
            except (OSError, KeyError, subprocess.SubprocessError) as exc:
                print(f"[marshall-x-sandbox] сервер не запущен: {exc.__class__.__name__}", file=sys.stderr, flush=True)
                return
            assert proc.stdin is not None and proc.stdout is not None

            async def to_child() -> None:
                try:
                    while chunk := await reader.read(65536):
                        proc.stdin.write(chunk)
                        await proc.stdin.drain()
                except (ConnectionError, OSError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except (OSError, RuntimeError):
                        pass

            async def from_child() -> None:
                try:
                    while chunk := await proc.stdout.read(65536):
                        writer.write(chunk)
                        await writer.drain()
                except (ConnectionError, OSError):
                    pass

            tasks = [asyncio.create_task(to_child()), asyncio.create_task(from_child())]
            await tasks[1]  # процесс закрыл stdout — сессия окончена
            tasks[0].cancel()
        finally:
            self.active -= 1
            if proc is not None and proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 5)
                except asyncio.TimeoutError:
                    proc.kill()
            writer.close()


def connect(socket_path: str, stdin=None, stdout=None, user: str | None = None) -> int:
    """Клиент: stdin → сокет, сокет → stdout. Так LibreChat видит обычный stdio-сервер.

    user — id человека (по умолчанию MARSHALL_X_USER_ID, его подставляет LibreChat).
    Без корректного id мост не подключается: иначе все люди попали бы в одну папку.
    """
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    user = os.environ.get("MARSHALL_X_USER_ID", "") if user is None else user
    try:
        hello = hello_line(user)
    except ValueError:
        print("[marshall-x-sandbox] неизвестно, чей это сеанс (MARSHALL_X_USER_ID пуст или некорректен)",
              file=sys.stderr, flush=True)
        return 2
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(socket_path)
        sock.sendall(hello)
    except OSError as exc:
        print(f"[marshall-x-sandbox] песочница недоступна ({exc.__class__.__name__}): {socket_path}",
              file=sys.stderr, flush=True)
        sock.close()
        return 1

    def upstream() -> None:
        try:
            while chunk := stdin.read1(65536) if hasattr(stdin, "read1") else stdin.read(65536):
                sock.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threading.Thread(target=upstream, daemon=True).start()
    try:
        while chunk := sock.recv(65536):
            stdout.write(chunk)
            stdout.flush()
    except OSError:
        pass
    finally:
        sock.close()
    return 0


def run_connect(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Подключиться к MCP-серверу в песочнице через unix-сокет")
    ap.add_argument("socket")
    return connect(ap.parse_args(argv).socket)


def run_serve(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Запускать MCP-сервер на каждое подключение к unix-сокету")
    ap.add_argument("--socket", required=True)
    ap.add_argument("--max-sessions", type=int, default=MAX_SESSIONS)
    ap.add_argument("--mode", default="660", help="права на сокет (восьмеричные)")
    ap.add_argument("--user-dir", action="append", default=[],
                    help="папка человека, создаётся перед запуском, например /workspace/{user}")
    ap.add_argument("--env", action="append", default=[], metavar="NAME=VALUE",
                    help="переменная окружения сервера, {user} заменяется на id человека")
    ap.add_argument("--uid-range", default=None, metavar="FROM-TO",
                    help="свой uid каждому человеку из диапазона (нужен root с CAP_SETUID/SETGID/CHOWN)")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        ap.error("укажите команду MCP-сервера после --")
    try:
        uid_range = parse_uid_range(args.uid_range) if args.uid_range else None
    except ValueError as exc:
        ap.error(str(exc))
    env = {}
    for item in args.env:
        name, sep, value = item.partition("=")
        if not sep or not name:
            ap.error(f"--env ожидает NAME=VALUE: {item}")
        env[name] = value
    try:
        server = SandboxServer(args.socket, cmd, args.max_sessions, int(args.mode, 8), args.user_dir, env,
                               uid_range=uid_range)
    except ValueError as exc:
        ap.error(str(exc))

    async def main() -> None:
        srv = await server.start()
        print(f"[marshall-x-sandbox] {args.socket} → {' '.join(cmd)}", file=sys.stderr, flush=True)
        async with srv:
            await srv.serve_forever()

    asyncio.run(main())
    return 0
