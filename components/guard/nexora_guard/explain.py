"""Объяснения решений простым языком — для человека, который не разбирается в AI."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from .policy import Decision, ToolCall

_ACTION_PHRASES = {
    "read": "посмотреть данные",
    "write": "создать или изменить файл / запись",
    "send": "отправить сообщение",
    "publish": "опубликовать что-то от вашего имени",
    "delete": "удалить данные",
    "pay": "провести оплату или перевод денег",
    "execute": "запустить программу или команду",
    "unknown": "выполнить действие",
}

_PREVIEW_KEYS = ("text", "message", "body", "content", "caption", "subject", "title")
_TARGET_LABELS = {
    "to": "кому", "recipient": "кому", "recipients": "кому", "chat_id": "чат", "channel": "канал",
    "account": "аккаунт", "path": "файл", "url": "адрес", "amount": "сумма",
}


def _short(value: Any, limit: int = 80) -> str:
    text = value if isinstance(value, str) else str(value)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def describe_call(call: "ToolCall", action: str) -> str:
    phrase = _ACTION_PHRASES.get(action, _ACTION_PHRASES["unknown"])
    parts = [f"Агент хочет {phrase} через «{call.server_label or call.server}»."]
    targets = [f"{label} — {_short(call.arguments[k], 60)}" for k, label in _TARGET_LABELS.items() if k in call.arguments]
    if targets:
        parts.append(("; ".join(targets)).capitalize() + ".")
    for key in _PREVIEW_KEYS:
        if key in call.arguments:
            parts.append(f"Текст: «{_short(call.arguments[key])}».")
            break
    return " ".join(parts)


def explain(call: "ToolCall", action: str, decision: "Decision", reasons: list[str]) -> str:
    base = describe_call(call, action)
    why = (" Причина: " + "; ".join(reasons) + ".") if reasons else ""
    value = getattr(decision, "value", decision)
    if value == "allow":
        return base + " Это безопасно — выполняю." + why
    if value == "confirm":
        return base + why + " Разрешить?"
    return base + why + " Я это заблокировал, чтобы защитить вас."
