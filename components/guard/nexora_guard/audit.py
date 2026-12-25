"""Аудит-лог с цепочкой хешей (облегчённый «Vault» из AgentGuard).

Каждая запись содержит хеш предыдущей. Если кто-то удалит или изменит
строку в середине файла, verify() покажет, где порвалась цепочка.
Аргументы инструментов не пишутся целиком — только их хеш и ключи,
чтобы в журнал не попадали личные данные.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line)["hash"]
        return last

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            record = {"ts": round(time.time(), 3), "event": event, "data": data, "prev": self._last}
            record["hash"] = _digest(record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._last = record["hash"]
            return record

    def verify(self) -> dict[str, Any]:
        prev = GENESIS
        count = 0
        if not self.path.exists():
            return {"ok": True, "records": 0}
        with self.path.open(encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                claimed = record.pop("hash")
                if record.get("prev") != prev or _digest(record) != claimed:
                    return {"ok": False, "records": count, "broken_at_line": lineno}
                prev = claimed
                count += 1
        return {"ok": True, "records": count}


def redact_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    return {"keys": sorted(arguments.keys()), "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()}
