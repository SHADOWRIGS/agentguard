"""Движок политик Marshall X Guard.

Порядок проверки вызова инструмента:
1. Жёсткие запреты по аргументам (секреты, системные пути, выход из папки).
2. Класс действия: из каталога (надёжно) или по имени инструмента (эвристика).
3. Правило для класса действия из YAML-политики.
4. Усилители риска: массовые рассылки, чужие домены, частота действий.
5. Персональные разрешения пользователя (режим «профи»).

Итог всегда объясняется человеческим языком (см. explain.py).
"""

from __future__ import annotations

import posixpath
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .explain import explain


class Decision(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"


# Чем больше число, тем строже решение. Нужен для «ужесточения» вердикта.
_STRICTNESS = {Decision.ALLOW: 0, Decision.CONFIRM: 1, Decision.DENY: 2}

ACTION_CLASSES = (
    "read", "write", "send", "publish", "delete", "pay", "execute", "unknown",
)

# Эвристика по имени инструмента, если каталог ничего не сказал.
# Порядок важен: сначала самые опасные классы.
_NAME_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("pay", ("pay", "transfer", "charge", "purchase", "checkout", "invoice_send", "withdraw")),
    ("execute", ("exec", "shell", "run_command", "bash", "eval", "terminal", "run_code", "spawn")),
    ("delete", ("delete", "remove", "trash", "drop", "purge", "destroy", "unlink", "wipe")),
    ("publish", ("publish", "post", "tweet", "upload_video", "share_public", "deploy")),
    ("send", ("send", "reply", "forward", "email", "message", "notify", "invite", "dm")),
    ("write", ("write", "create", "update", "edit", "save", "append", "insert", "set", "move", "rename", "commit")),
    ("read", ("read", "get", "list", "search", "fetch", "find", "query", "view", "show", "describe", "download")),
]

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("приватный ключ", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("ключ AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("токен GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("ключ OpenAI/Anthropic", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("токен Telegram-бота", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
    ("токен Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("seed-фраза кошелька", re.compile(r"\b(?:seed|mnemonic|сид)[ -]?(?:phrase|фраза)?\s*[:=]", re.I)),
]

_FORBIDDEN_PATHS = (
    "/etc/", "/root/", "/var/", "/proc/", "/sys/", "/boot/", "/dev/",
    "~/.ssh", ".ssh/", ".aws/", ".gnupg", ".env", "id_rsa", "id_ed25519",
    "c:\\windows", "/library/keychains",
)

_PATH_KEYS = ("path", "paths", "file", "filename", "filepath", "dir", "directory", "target", "destination", "source")
# id человека для папок «только своё» — тот же формат, что в песочнице (sandbox.USER_ID).
_USER_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_USER_PLACEHOLDER = "{user}"
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_URL_KEYS = ("url", "uri", "link", "webhook", "endpoint")
_RECIPIENT_KEYS = ("to", "recipients", "cc", "bcc", "chat_ids", "users", "emails", "channels")


@dataclass
class ToolCall:
    user_id: str
    server: str
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    # Класс действия из проверенного каталога (надёжнее эвристики).
    action_class: str | None = None
    # Уровень риска сервера из каталога: low / medium / high / unverified.
    server_risk: str = "unverified"
    # Понятное человеку имя инструмента из каталога («Файлы в рабочей папке»).
    server_label: str | None = None
    # Какие аргументы инструмента — пути (из каталога). Добавляются к _PATH_KEYS, а не заменяют их.
    path_args: list[str] = field(default_factory=list)

    @property
    def qualified_name(self) -> str:
        return f"{self.server}.{self.tool}"


@dataclass
class Verdict:
    decision: Decision
    action_class: str
    reasons: list[str]
    explanation: str
    rule: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "action_class": self.action_class,
            "reasons": self.reasons,
            "explanation": self.explanation,
            "rule": self.rule,
        }


_ESCALATING = ("pay", "execute", "delete", "publish")


def _tokens(tool_name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool_name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def _match(token: str) -> str | None:
    for action, hints in _NAME_HINTS:
        for hint in hints:
            if token == hint or ("_" not in hint and len(hint) >= 5 and token.startswith(hint) and token != hint + "s"):
                return action
    return None


def classify(tool_name: str) -> str:
    """Определяет класс действия по имени инструмента.

    Сначала смотрим на глагол (первое слово: send_message, get_posts),
    затем повышаем класс, если в имени есть опасное слово (create_post → publish).
    """
    tokens = _tokens(tool_name)
    if not tokens:
        return "unknown"
    joined = "_".join(tokens)
    for action, hints in _NAME_HINTS:  # составные подсказки вида run_command
        if any("_" in h and h in joined for h in hints):
            return action
    verb = _match(tokens[0])
    others = [_match(t) for t in tokens[1:]]
    escalations = [a for a in others if a in _ESCALATING]
    if verb is None:
        found = [a for a in [*escalations, *others] if a]
        if not found:
            return "unknown"
        order = [a for a, _ in _NAME_HINTS]
        return min(found, key=order.index)
    if escalations and verb not in ("read",):
        order = [a for a, _ in _NAME_HINTS]
        return min([verb, *escalations], key=order.index)
    return verb


_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _has_card_number(text: str) -> bool:
    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            return True
    return False


def _iter_strings(value: Any, key: str = "") -> list[tuple[str, str]]:
    """Все строковые значения аргументов вместе с их ключами (рекурсивно)."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((key, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            out.extend(_iter_strings(v, str(k).lower()))
    elif isinstance(value, (list, tuple)):
        for v in value:
            out.extend(_iter_strings(v, key))
    return out


def _count_recipients(arguments: dict[str, Any]) -> int:
    total = 0
    for k, v in arguments.items():
        if str(k).lower() not in _RECIPIENT_KEYS:
            continue
        if isinstance(v, (list, tuple)):
            total += len(v)
        elif isinstance(v, str):
            total += len([p for p in re.split(r"[,;\s]+", v) if p])
        elif v:
            total += 1
    return total


def resolve_in_root(raw: str, root: str) -> str | None:
    """Где окажется путь `raw` для сервера, которому разрешена только папка `root`.

    Повторяет правила @modelcontextprotocol/server-filesystem: абсолютный путь берётся как
    есть, относительный — от папки человека. Сравнение по компонентам, а не startswith
    (`/workspace/alice2` — не папка `alice`, см. CVE-2025-53110). Всё, что сервер может
    понять иначе, чем Guard (`~`, `C:`, `\\`, NUL, `..`), — None, то есть отказ.
    Символические ссылки Guard не видит: их проверяет сервер (realpath), а чужие папки
    закрыты ещё и правами (у каждого человека свой uid в песочнице).
    """
    if not isinstance(raw, str) or "\x00" in raw or "\\" in raw or raw.startswith("~") or _WINDOWS_DRIVE.match(raw):
        return None
    full = raw if raw.startswith("/") else root + "/" + raw
    parts = [c for c in full.split("/") if c not in ("", ".")]
    if ".." in parts:
        return None
    norm = "/" + "/".join(parts)
    return norm if norm == root or norm.startswith(root + "/") else None


def _stricter(a: Decision, b: Decision) -> Decision:
    return a if _STRICTNESS[a] >= _STRICTNESS[b] else b


class Policy:
    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.rules: dict[str, str] = config.get("actions", {})
        self.sandbox_roots: list[str] = [
            r.rstrip("/") + "/" for r in config.get("sandbox_roots", ["/workspace"])
        ]
        self.trusted_domains: set[str] = set(config.get("trusted_domains", []))
        self.bulk_threshold: int = int(config.get("bulk_recipients_threshold", 5))
        rate = config.get("rate_limit", {})
        self.rate_window: float = float(rate.get("window_seconds", 60))
        self.rate_max: int = int(rate.get("max_sensitive_actions", 10))
        self.unverified_servers: str = config.get("unverified_servers", "confirm")
        # user_id -> {qualified tool name -> decision}
        self.user_overrides: dict[str, dict[str, str]] = config.get("user_overrides", {})
        self._recent: dict[str, deque[float]] = defaultdict(deque)
        # server id -> папка человека, например filesystem: /workspace/{user}.
        # Для этих серверов любой путь вне папки человека — запрет (второй слой после сервера).
        self.user_scoped: dict[str, str] = {}
        for server, template in (config.get("user_scoped_servers") or {}).items():
            template = str(template).rstrip("/")
            parts = template.split("/")
            if (not template.startswith("/") or template.count(_USER_PLACEHOLDER) != 1
                    or _USER_PLACEHOLDER not in parts or ".." in parts or "." in parts):
                raise ValueError(f"user_scoped_servers.{server}: нужен абсолютный путь с отдельным компонентом "
                                 f"{_USER_PLACEHOLDER}, например /workspace/{_USER_PLACEHOLDER}")
            self.user_scoped[str(server)] = template
        for action in ACTION_CLASSES:
            if action not in self.rules:
                raise ValueError(f"policy has no rule for action class '{action}'")

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        with open(path, encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh))

    # --- проверки ---------------------------------------------------------

    def _hard_denies(self, call: ToolCall) -> list[str]:
        reasons: list[str] = []
        strings = _iter_strings(call.arguments)
        for _, text in strings:
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(text):
                    reasons.append(f"в данных похоже есть {label}")
                    break
            else:
                if _has_card_number(text):
                    reasons.append("в данных похоже есть номер банковской карты")
        for key, text in strings:
            if key not in _PATH_KEYS:
                continue
            low = text.lower().replace("\\", "/")
            if ".." in low.split("/"):
                reasons.append(f"путь «{text}» пытается выйти из рабочей папки")
            elif any(bad in low for bad in _FORBIDDEN_PATHS):
                reasons.append(f"путь «{text}» ведёт в системную или секретную папку")
        return reasons

    def _outside_sandbox(self, call: ToolCall) -> list[str]:
        out = []
        for key, text in _iter_strings(call.arguments):
            if key in _PATH_KEYS and text.startswith("/"):
                if not any(text.startswith(root) or text + "/" == root for root in self.sandbox_roots):
                    out.append(text)
        return out

    def _user_root_violations(self, call: ToolCall) -> list[str]:
        """Для серверов «только своя папка»: каждый путь должен остаться в /workspace/<id>."""
        template = self.user_scoped.get(call.server)
        if template is None:
            return []
        if not _USER_ID.match(call.user_id or ""):
            return ["неизвестно, чья это папка (некорректный id человека)"]
        if call.action_class not in ACTION_CLASSES or call.action_class == "unknown":
            # Новый инструмент после обновления сервера: какие у него аргументы-пути, неизвестно.
            return [f"инструмент «{call.tool}» не описан в каталоге Marshall X"]
        root = template.replace(_USER_PLACEHOLDER, call.user_id)
        keys = set(_PATH_KEYS) | {a.lower() for a in call.path_args}
        bad = []
        for key, text in _iter_strings(call.arguments):
            if key in keys and resolve_in_root(text, root) is None:
                bad.append(text)
        if not bad:
            return []
        # Сами пути в причину не пишем: причины попадают в журнал, а там — только ключи и хеш.
        return ["путь вне вашей личной папки" + (f" ({len(bad)} шт.)" if len(bad) > 1 else "")]

    def _foreign_domains(self, call: ToolCall) -> list[str]:
        domains = []
        for key, text in _iter_strings(call.arguments):
            if key in _URL_KEYS or text.startswith(("http://", "https://")):
                host = (urlparse(text).hostname or "").lower()
                if host and not any(host == d or host.endswith("." + d) for d in self.trusted_domains):
                    domains.append(host)
        return sorted(set(domains))

    def _rate_exceeded(self, user_id: str, now: float) -> bool:
        window = self._recent[user_id]
        while window and now - window[0] > self.rate_window:
            window.popleft()
        return len(window) >= self.rate_max

    # --- главное ----------------------------------------------------------

    def evaluate(self, call: ToolCall, now: float | None = None) -> Verdict:
        now = time.time() if now is None else now
        action = call.action_class if call.action_class in ACTION_CLASSES else classify(call.tool)

        hard = self._hard_denies(call)
        if hard:
            return Verdict(Decision.DENY, action, hard, explain(call, action, Decision.DENY, hard), "hard_deny")

        scoped = self._user_root_violations(call)
        if scoped:
            return Verdict(Decision.DENY, action, scoped, explain(call, action, Decision.DENY, scoped),
                           "outside_user_root")

        decision = Decision(self.rules[action])
        rule = f"action:{action}"
        reasons: list[str] = []

        if call.server_risk == "unverified" and action != "read":
            unverified = Decision(self.unverified_servers)
            if _STRICTNESS[unverified] > _STRICTNESS[decision]:
                reasons.append("инструмент не прошёл проверку каталога Marshall X")
                decision, rule = unverified, "unverified_server"
        if call.server_risk == "high" and decision == Decision.ALLOW and action != "read":
            reasons.append("у этого инструмента высокий уровень риска")
            decision, rule = Decision.CONFIRM, "high_risk_server"

        if action == "write":
            outside = self._outside_sandbox(call)
            if outside:
                reasons.append("запись вне рабочей папки Marshall X: " + ", ".join(outside))
                decision, rule = _stricter(decision, Decision.CONFIRM), "write_outside_sandbox"

        if action in ("send", "publish"):
            n = _count_recipients(call.arguments)
            if n >= self.bulk_threshold:
                reasons.append(f"массовая отправка: {n} получателей")
                decision, rule = _stricter(decision, Decision.CONFIRM), "bulk_send"

        foreign = self._foreign_domains(call)
        if foreign and action not in ("read",):
            reasons.append("данные уходят на внешние сайты: " + ", ".join(foreign))
            decision, rule = _stricter(decision, Decision.CONFIRM), "foreign_domain"

        sensitive = action not in ("read",)
        if sensitive and self._rate_exceeded(call.user_id, now):
            reasons.append("слишком много действий подряд — похоже на зацикливание агента")
            decision, rule = _stricter(decision, Decision.CONFIRM), "rate_limit"

        # Персональные разрешения (режим «профи») могут смягчить confirm → allow,
        # но никогда не отменяют deny по жёстким правилам и классам pay/execute.
        override = self.user_overrides.get(call.user_id, {}).get(call.qualified_name)
        if override == "allow" and decision == Decision.CONFIRM and action not in ("pay", "execute", "delete"):
            reasons.append("вы разрешили этот инструмент без подтверждения")
            decision, rule = Decision.ALLOW, "user_override"
        elif override == "deny":
            reasons.append("вы запретили этот инструмент")
            decision, rule = Decision.DENY, "user_override"

        if sensitive:
            self._recent[call.user_id].append(now)

        return Verdict(decision, action, reasons, explain(call, action, decision, reasons), rule)
