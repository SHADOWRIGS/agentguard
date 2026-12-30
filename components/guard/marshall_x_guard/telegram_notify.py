"""Подтверждения Marshall X Guard в Telegram.

Когда Guard ставит действие на `confirm`, бот присылает человеку сообщение
с объяснением и тремя кнопками: «Разрешить», «Запретить» и «Открыть страницу».

Чем это строже типичных решений (n8n, astrid-telegram, примеры с Google ADK):
  * Кнопку засчитываем, только если её нажал тот самый человек в своём личном
    чате с ботом (`from.id` == `chat.id` == привязанный чат). В группах — никогда.
  * Срок жизни запроса проверяется в момент нажатия (тем же ApprovalStore),
    а не «когда-нибудь при следующей отправке».
  * Разрешение остаётся привязанным к отпечатку действия (инструмент + аргументы)
    и одноразовым — Telegram только меняет статус, ничего не выполняет сам.
  * Вебхук принимает запросы только с заголовком
    `X-Telegram-Bot-Api-Secret-Token` (сравнение за постоянное время).
  * Текст уходит без parse_mode — разметку из аргументов агента нельзя внедрить.
  * Привязка Telegram к человеку — только одноразовым кодом (10 минут) из
    ссылки `t.me/<бот>?start=<код>`; занятую привязку код не перезаписывает.
  * Токен бота и номера чатов не пишутся в журнал.

Нет токена бота — модуль выключен, Guard работает как раньше (ссылка в чате).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable

import httpx

API = "https://api.telegram.org"
LINK_TTL = 600  # код привязки живёт 10 минут
MAX_CODES = 1000
CALLBACK_PREFIX = "nxg"  # nxg:a:<id> / nxg:d:<id>  (≤ 64 байт — предел Telegram)
_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,40}$")

Caller = Callable[[str, dict[str, Any]], dict[str, Any]]


class TelegramError(Exception):
    pass


def make_caller(token: str, client: httpx.Client | None = None) -> Caller:
    http = client or httpx.Client(timeout=10)

    def call(method: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            r = http.post(f"{API}/bot{token}/{method}", json=params)
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            # Не пишем исключение целиком: в нём может оказаться URL с токеном.
            raise TelegramError(f"Telegram недоступен ({exc.__class__.__name__})") from None
        if not data.get("ok"):
            raise TelegramError(str(data.get("description", "ошибка Telegram"))[:200])
        return data.get("result") or {}

    return call


class TelegramLinks:
    """Кто из людей Marshall X в каком личном чате Telegram получает подтверждения.

    Хранится в JSON рядом с журналом (права 600). Статическая привязка для
    владельца задаётся переменной MARSHALL_X_TELEGRAM_LINKS="user_id:chat_id,…".
    """

    def __init__(self, path: str | Path | None = None, static: dict[str, int] | None = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._links: dict[str, int] = {}
        self._codes: dict[str, tuple[str, float]] = {}
        if self.path and self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                self._links = {str(k): int(v) for k, v in raw.items()}
            except (ValueError, TypeError, AttributeError):
                self._links = {}
        self._static = dict(static or {})

    @staticmethod
    def parse_static(value: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for part in (value or "").split(","):
            if ":" in part:
                user, chat = part.rsplit(":", 1)
                user, chat = user.strip(), chat.strip()
                if user and chat.lstrip("-").isdigit() and int(chat) > 0:  # только личные чаты
                    out[user] = int(chat)
        return out

    def chat_for(self, user_id: str) -> int | None:
        with self._lock:
            return self._static.get(user_id, self._links.get(user_id))

    def user_for_chat(self, chat_id: int) -> str | None:
        with self._lock:
            for user, chat in {**self._links, **self._static}.items():
                if chat == chat_id:
                    return user
        return None

    def new_code(self, user_id: str, now: float | None = None) -> str:
        now = time.time() if now is None else now
        code = secrets.token_urlsafe(16)  # 22 символа, разрешены в deep link
        with self._lock:
            self._codes = {c: v for c, v in self._codes.items() if now - v[1] <= LINK_TTL}
            if len(self._codes) >= MAX_CODES:  # кто-то обновляет страницу без конца — старые коды сгорают
                for old in sorted(self._codes, key=lambda c: self._codes[c][1])[: len(self._codes) - MAX_CODES + 1]:
                    del self._codes[old]
            self._codes[code] = (user_id, now)
        return code

    def redeem(self, code: str, chat_id: int, now: float | None = None) -> str | None:
        """Одноразово привязывает чат. Возвращает user_id или None."""
        now = time.time() if now is None else now
        if not _CODE_RE.match(code or "") or chat_id <= 0:
            return None
        with self._lock:
            entry = self._codes.pop(code, None)
            if entry is None or now - entry[1] > LINK_TTL:
                return None
            user_id = entry[0]
            if user_id in self._static or user_id in self._links:
                return None  # чужой код не перехватит существующую привязку
            if chat_id in self._links.values() or chat_id in self._static.values():
                return None  # один чат — один человек
            self._links[user_id] = chat_id
            self._save()
        return user_id

    def unlink_chat(self, chat_id: int) -> str | None:
        with self._lock:
            for user, chat in list(self._links.items()):
                if chat == chat_id:
                    del self._links[user]
                    self._save()
                    return user
        return None

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._links), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)


_DONE_RU = {"approved": "Разрешено ✓ Вернитесь в чат Marshall X и напишите «готово».",
            "denied": "Запрещено ✕ Агент это не выполнит.",
            "expired": "Время вышло. Если действие ещё нужно — попросите агента снова.",
            "used": "Уже выполнено."}


class TelegramNotifier:
    def __init__(self, call: Caller, links: TelegramLinks, public_url: str = "",
                 webhook_secret: str = "", bot_username: str = ""):
        self.call = call
        self.links = links
        self.public_url = public_url.rstrip("/")
        self.webhook_secret = webhook_secret
        self._bot_username = bot_username.lstrip("@")
        self._sent: dict[str, tuple[int, int]] = {}  # approval_id -> (chat_id, message_id)
        self._lock = threading.Lock()

    # --- исходящие ---

    def bot_username(self) -> str:
        if not self._bot_username:
            try:
                self._bot_username = str(self.call("getMe", {}).get("username") or "")
            except TelegramError:
                return ""
        return self._bot_username

    def link_url(self, user_id: str) -> str | None:
        """Ссылка «Присылать в Telegram» для человека, у которого ещё нет привязки."""
        if self.links.chat_for(user_id) is not None:
            return None
        name = self.bot_username()
        if not name:
            return None
        return f"https://t.me/{name}?start={self.links.new_code(user_id)}"

    def _keyboard(self, approval_id: str) -> dict[str, Any]:
        row = [{"text": "Разрешить", "callback_data": f"{CALLBACK_PREFIX}:a:{approval_id}"},
               {"text": "Запретить", "callback_data": f"{CALLBACK_PREFIX}:d:{approval_id}"}]
        rows = [row]
        if self.public_url.startswith("https://"):
            rows.append([{"text": "Открыть страницу", "url": f"{self.public_url}/confirm/{approval_id}"}])
        return {"inline_keyboard": rows}

    def notify(self, approval_id: str, user_id: str, explanation: str) -> str:
        """Отправляет запрос. Возвращает 'sent' / 'not_linked' / 'duplicate' / 'error'."""
        chat = self.links.chat_for(user_id)
        if chat is None:
            return "not_linked"
        with self._lock:
            if approval_id in self._sent:
                return "duplicate"
            self._sent[approval_id] = (chat, 0)
        text = f"Marshall X · нужно ваше решение\n\n{explanation}\n\nЗапрос действует 5 минут."
        try:
            msg = self.call("sendMessage", {"chat_id": chat, "text": text[:4096],
                                            "reply_markup": self._keyboard(approval_id)})
        except TelegramError:
            with self._lock:
                self._sent.pop(approval_id, None)
            return "error"
        with self._lock:
            self._sent[approval_id] = (chat, int(msg.get("message_id") or 0))
        return "sent"

    def mark_decided(self, approval_id: str, status: str) -> None:
        """Убирает кнопки, если человек решил на странице, а не в Telegram."""
        with self._lock:
            chat, message_id = self._sent.get(approval_id, (0, 0))
        if chat and message_id:
            self._edit(chat, message_id, status)

    def _edit(self, chat: int, message_id: int, status: str) -> None:
        try:
            self.call("editMessageText", {"chat_id": chat, "message_id": message_id,
                                          "text": "Marshall X · " + _DONE_RU.get(status, status),
                                          "reply_markup": {"inline_keyboard": []}})
        except TelegramError:
            pass

    # --- входящие (вебхук) ---

    def secret_ok(self, header_value: str) -> bool:
        return bool(self.webhook_secret) and hmac.compare_digest(
            (header_value or "").encode(), self.webhook_secret.encode())

    def handle_update(self, update: dict[str, Any], decide: Callable[[str, bool, str], Any]) -> dict[str, Any]:
        """Обрабатывает update. `decide(approval_id, approve, user_id)` → Pending | None,
        бросает PermissionError, если запрос чужой."""
        if "callback_query" in update:
            return self._on_callback(update["callback_query"] or {}, decide)
        msg = update.get("message") or {}
        chat = msg.get("chat") or {}
        if chat.get("type") != "private":
            return {"handled": "ignored"}
        chat_id = int(chat.get("id") or 0)
        text = str(msg.get("text") or "").strip()
        if text.startswith("/start"):
            parts = text.split(maxsplit=1)
            user = self.links.redeem(parts[1], chat_id) if len(parts) == 2 else None
            reply = ("Готово: запросы Marshall X на подтверждение будут приходить сюда. Отключить — /stop."
                     if user else
                     "Это бот Marshall X. Чтобы получать сюда запросы на подтверждение, нажмите "
                     "«Присылать в Telegram» на странице подтверждения Marshall X (ссылка действует 10 минут).")
            self._say(chat_id, reply)
            return {"handled": "linked" if user else "start"}
        if text == "/stop":
            user = self.links.unlink_chat(chat_id)
            self._say(chat_id, "Отключено. Подтверждения снова будут только в чате Marshall X." if user
                      else "Этот чат не был подключён.")
            return {"handled": "unlinked" if user else "stop"}
        return {"handled": "ignored"}

    def _on_callback(self, q: dict[str, Any], decide: Callable[[str, bool, str], Any]) -> dict[str, Any]:
        qid = str(q.get("id") or "")
        data = str(q.get("data") or "")
        msg = q.get("message") or {}
        chat = msg.get("chat") or {}
        presser = int((q.get("from") or {}).get("id") or 0)
        chat_id = int(chat.get("id") or 0)
        parts = data.split(":")
        if len(parts) != 3 or parts[0] != CALLBACK_PREFIX or parts[1] not in ("a", "d") or not _ID_RE.match(parts[2]):
            self._answer(qid, "Неизвестная кнопка.")
            return {"handled": "bad_data"}
        # Только сам человек, только в личном чате, только привязанный чат.
        user = self.links.user_for_chat(chat_id) if chat.get("type") == "private" and presser == chat_id else None
        if user is None:
            self._answer(qid, "Эта кнопка не для вас.")
            return {"handled": "forbidden"}
        approval_id = parts[2]
        try:
            item = decide(approval_id, parts[1] == "a", user)
        except PermissionError:
            self._answer(qid, "Эта кнопка не для вас.")
            return {"handled": "forbidden"}
        if item is None:
            self._answer(qid, "Запрос не найден.")
            return {"handled": "not_found"}
        status = item.status
        self._answer(qid, {"approved": "Разрешено", "denied": "Запрещено"}.get(status, _DONE_RU.get(status, status)))
        if msg.get("message_id"):
            self._edit(chat_id, int(msg["message_id"]), status)
        return {"handled": "decided", "status": status, "approval_id": approval_id}

    def _answer(self, qid: str, text: str) -> None:
        if not qid:
            return
        try:
            self.call("answerCallbackQuery", {"callback_query_id": qid, "text": text[:200]})
        except TelegramError:
            pass

    def _say(self, chat_id: int, text: str) -> None:
        try:
            self.call("sendMessage", {"chat_id": chat_id, "text": text})
        except TelegramError:
            pass

    def set_webhook(self) -> dict[str, Any]:
        if not self.public_url.startswith("https://") or not self.webhook_secret:
            raise TelegramError("нужны MARSHALL_X_PUBLIC_URL (https) и MARSHALL_X_TELEGRAM_WEBHOOK_SECRET")
        return self.call("setWebhook", {"url": f"{self.public_url}/telegram/webhook",
                                        "secret_token": self.webhook_secret,
                                        "allowed_updates": ["message", "callback_query"],
                                        "drop_pending_updates": True})


def from_env(data_dir: str | Path) -> TelegramNotifier | None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        return None
    links = TelegramLinks(Path(data_dir) / "telegram_links.json",
                          static=TelegramLinks.parse_static(os.environ.get("MARSHALL_X_TELEGRAM_LINKS", "")))
    return TelegramNotifier(make_caller(token), links,
                            public_url=os.environ.get("MARSHALL_X_PUBLIC_URL", ""),
                            webhook_secret=os.environ.get("MARSHALL_X_TELEGRAM_WEBHOOK_SECRET", ""),
                            bot_username=os.environ.get("MARSHALL_X_TELEGRAM_BOT_USERNAME", ""))


def setup_webhook() -> int:
    """`marshall-x-telegram-webhook` — один раз после того, как вписали токен бота."""
    n = from_env(os.environ.get("MARSHALL_X_GUARD_DATA", "data"))
    if n is None:
        print("TELEGRAM_BOT_TOKEN пуст — Telegram выключен.")
        return 1
    try:
        n.set_webhook()
    except TelegramError as exc:
        print(f"Не получилось: {exc}")
        return 1
    print(f"✅ Вебхук подключён: {n.public_url}/telegram/webhook")
    return 0
