"""Аудит-лог с цепочкой хешей (облегчённый «Vault» из Marshall X).

Каждая запись содержит хеш предыдущей. Если кто-то удалит или изменит
строку в середине файла, verify() покажет, где порвалась цепочка.

Обрезка хвоста (удалили последние строки или весь файл) цепочку не рвёт, поэтому
рядом лежит контрольная точка ``<журнал>.checkpoint``: число записей и хеш
последней, с HMAC, если задан MARSHALL_X_GUARD_AUDIT_KEY. verify() сверяет журнал
с ней. Ограничение: кто может переписать оба файла (и знает ключ), тот подделает
и точку; от этого защищает только внешний якорь (WORM / TSA).
Аргументы инструментов не пишутся целиком — только их хеш и ключи,
чтобы в журнал не попадали личные данные.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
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
        self.checkpoint_path = self.path.with_name(self.path.name + ".checkpoint")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = os.environ.get("MARSHALL_X_GUARD_AUDIT_KEY", "").encode()
        self._lock = threading.Lock()
        self._last, self._count = self._read_tail()
        cp = self._read_checkpoint()
        if cp is None and self._count and os.environ.get("MARSHALL_X_GUARD_AUDIT_BOOTSTRAP", "") == "1":
            # A journal from before checkpoints existed, adopted on purpose (one-time
            # upgrade step): start a checkpoint and say so in the chain. Without the
            # flag a journal with no checkpoint is "checkpoint missing": cutting the
            # tail and deleting the checkpoint must not be silently re-adopted.
            self._write_checkpoint()
            self.append("checkpoint_bootstrap", {"records_before": self._count})

    def _read_tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS, 0
        last, n = GENESIS, 0
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line)["hash"]
                    n += 1
        return last, n

    def _cp_mac(self, records: int, last: str) -> str:
        msg = f"{records}|{last}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest() if self._key else hashlib.sha256(msg).hexdigest()

    def _read_checkpoint(self) -> dict[str, Any] | None:
        try:
            return json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            return {"records": -1, "hash": "", "mac": ""}  # unreadable = broken

    def _write_checkpoint(self) -> None:
        cp = {"records": self._count, "hash": self._last, "mac": self._cp_mac(self._count, self._last)}
        tmp = self.checkpoint_path.with_name(self.checkpoint_path.name + ".tmp")
        tmp.write_text(json.dumps(cp), encoding="utf-8")
        os.replace(tmp, self.checkpoint_path)

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cp = self._read_checkpoint()
            if cp is None and self._count:
                raise RuntimeError("audit log has no checkpoint (cut and checkpoint deleted?); refusing to "
                                   "append. After an upgrade adopt it once with MARSHALL_X_GUARD_AUDIT_BOOTSTRAP=1")
            if cp is not None and (cp.get("records") != self._count or cp.get("hash") != self._last):
                # The journal on disk is not the one the checkpoint describes
                # (cut, replaced, or written by someone else): fail closed.
                raise RuntimeError("audit log does not match its checkpoint; refusing to append")
            record = {"ts": round(time.time(), 3), "event": event, "data": data, "prev": self._last}
            record["hash"] = _digest(record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._last = record["hash"]
            self._count += 1
            self._write_checkpoint()
            return record

    def verify(self) -> dict[str, Any]:
        prev = GENESIS
        count = 0
        cp = self._read_checkpoint()
        if cp is not None and not hmac.compare_digest(
                str(cp.get("mac", "")), self._cp_mac(int(cp.get("records", -1)), str(cp.get("hash", "")))):
            return {"ok": False, "records": 0, "error": "checkpoint signature does not match"}
        if not self.path.exists():
            if cp is not None and cp.get("records", 0) > 0:
                return {"ok": False, "records": 0, "error": "audit log missing, checkpoint says "
                        f"{cp.get('records')} records"}
            return {"ok": True, "records": 0, "keyed": bool(self._key)}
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
        if cp is None:
            if count:
                return {"ok": False, "records": count, "error": "checkpoint missing"}
        elif cp.get("records") != count or cp.get("hash") != prev:
            return {"ok": False, "records": count, "error": "truncated or replaced: checkpoint says "
                    f"{cp.get('records')} records"}
        return {"ok": True, "records": count, "keyed": bool(self._key)}


def redact_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    return {"keys": sorted(arguments.keys()), "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()}
