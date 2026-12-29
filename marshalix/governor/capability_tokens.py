from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    action: str
    args_hash: str
    expires_at: float
    signature: str


class CapabilityTokenIssuer:
    """Одноразовые токены исполнения: исключают подмену аргументов и повторный вызов."""

    def __init__(self, secret_key: str, default_ttl_sec: float = 30.0) -> None:
        self._key = secret_key.encode("utf-8")
        self._default_ttl = default_ttl_sec
        self._used: set[str] = set()

    @staticmethod
    def hash_args(args: dict[str, Any]) -> str:
        raw = json.dumps(args, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def _sign(self, token_id: str, action: str, args_hash: str, expires_at: float) -> str:
        msg = f"{token_id}|{action}|{args_hash}|{expires_at:.3f}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue(self, action: str, args: dict[str, Any], ttl_sec: float | None = None) -> CapabilityToken:
        token_id = secrets.token_hex(12)
        args_hash = self.hash_args(args)
        expires_at = time.time() + (ttl_sec if ttl_sec is not None else self._default_ttl)
        sig = self._sign(token_id, action.strip().lower(), args_hash, expires_at)
        return CapabilityToken(token_id, action.strip().lower(), args_hash, expires_at, sig)

    def consume(self, token: CapabilityToken, action: str, args: dict[str, Any]) -> tuple[bool, str]:
        if token.token_id in self._used:
            return False, "TOKEN_ALREADY_USED"
        if time.time() > token.expires_at:
            return False, "TOKEN_EXPIRED"
        canon_action = action.strip().lower()
        if token.action != canon_action:
            return False, "ACTION_MISMATCH"
        if token.args_hash != self.hash_args(args):
            return False, "ARGS_HASH_MISMATCH"
        expected = self._sign(token.token_id, canon_action, token.args_hash, token.expires_at)
        if not hmac.compare_digest(expected, token.signature):
            return False, "INVALID_SIGNATURE"
        self._used.add(token.token_id)
        return True, "OK"
