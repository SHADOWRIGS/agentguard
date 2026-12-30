"""Очередь подтверждений: действие ждёт, пока человек нажмёт «Разрешить» или «Запретить»."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Pending:
    id: str
    user_id: str
    tool: str
    explanation: str
    created: float = field(default_factory=time.time)
    status: str = "pending"  # pending / approved / denied / expired / used
    decided_at: float | None = None
    # Отпечаток точного действия (инструмент + аргументы): разрешение действует
    # только на него и только один раз.
    fingerprint: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "tool": self.tool,
            "explanation": self.explanation,
            "status": self.status,
            "created": self.created,
            "decided_at": self.decided_at,
        }


class ApprovalStore:
    """Хранилище в памяти. Для нескольких реплик Guard заменяется на общее хранилище (Valkey, BSD) с тем же интерфейсом."""

    def __init__(self, ttl_seconds: float = 300, use_window_seconds: float = 600):
        self.ttl = ttl_seconds
        self.use_window = use_window_seconds
        self._items: dict[str, Pending] = {}
        self._lock = threading.Lock()

    def _expire(self, item: Pending, now: float) -> None:
        if item.status == "pending" and now - item.created > self.ttl:
            item.status, item.decided_at = "expired", now

    def create(self, user_id: str, tool: str, explanation: str, fingerprint: str = "", **meta: Any) -> Pending:
        # Check and insert under one lock: two identical requests at the same
        # moment used to create two pending approvals (two links for one action).
        with self._lock:
            now = time.time()
            if fingerprint:
                # Агент повторил то же действие, пока человек думает — не плодим ссылки.
                for existing in self._items.values():
                    self._expire(existing, now)
                    if (existing.user_id == user_id and existing.fingerprint == fingerprint
                            and existing.status == "pending"):
                        return existing
            item = Pending(id=secrets.token_urlsafe(12), user_id=user_id, tool=tool, explanation=explanation,
                           fingerprint=fingerprint, meta=meta)
            self._items[item.id] = item
            return item

    def consume_approved(self, user_id: str, fingerprint: str, now: float | None = None) -> Pending | None:
        """Одноразово использует разрешение на точно такое же действие."""
        now = time.time() if now is None else now
        with self._lock:
            for item in self._items.values():
                if (item.user_id == user_id and item.fingerprint == fingerprint and item.status == "approved"
                        and item.decided_at is not None and now - item.decided_at <= self.use_window):
                    item.status = "used"
                    return item
        return None

    def get(self, item_id: str, now: float | None = None) -> Pending | None:
        now = time.time() if now is None else now
        with self._lock:
            item = self._items.get(item_id)
            if item and item.status == "pending" and now - item.created > self.ttl:
                item.status, item.decided_at = "expired", now
            return item

    def decide(self, item_id: str, approve: bool, user_id: str | None = None) -> Pending | None:
        # pending -> approved/denied in one step under the lock: two clicks at
        # once (approve + deny) cannot both pass the "still pending?" check.
        with self._lock:
            item = self._items.get(item_id)
            if item is None:
                return None
            self._expire(item, time.time())
            if item.status != "pending":
                return item
            if user_id is not None and user_id != item.user_id:
                raise PermissionError("only the owner can decide on this action")
            item.status = "approved" if approve else "denied"
            item.decided_at = time.time()
            return item

    def list_for(self, user_id: str) -> list[Pending]:
        with self._lock:
            ids = [i.id for i in self._items.values() if i.user_id == user_id]
        return [p for p in (self.get(i) for i in ids) if p and p.status == "pending"]
