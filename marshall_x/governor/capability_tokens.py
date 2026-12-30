"""One-shot capability tokens for execution.

A token is issued only with an ALLOW and binds one action to the exact
arguments that were evaluated (SHA-256 of canonical JSON), with a short TTL and
an HMAC signature. ``consume`` refuses a replayed, expired, re-targeted or
re-argued token, which closes the TOCTOU gap between /v1/evaluate and
/v1/execute. The in-process ``_used`` set stops replays within one process; the
runtime gateway also takes a one-shot claim in the vault, so a token cannot be
used twice across restarts or replicas sharing the vault file.
"""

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
    # Who may use it (e.g. "tenant/agent"). Empty means anyone holding the token.
    subject: str = ""


class CapabilityTokenIssuer:
    """Одноразовые токены исполнения: исключают подмену аргументов и повторный вызов."""

    def __init__(self, secret_key: str, default_ttl_sec: float = 30.0) -> None:
        if not secret_key:
            raise ValueError("capability token key must not be empty")
        self._key = secret_key.encode("utf-8")
        self._default_ttl = default_ttl_sec
        self._used: set[str] = set()

    @staticmethod
    def hash_args(args: dict[str, Any]) -> str:
        raw = json.dumps(args, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def _sign(self, token_id: str, action: str, args_hash: str, expires_at: float, subject: str = "") -> str:
        msg = f"{token_id}|{action}|{args_hash}|{expires_at:.3f}"
        if subject:
            msg += f"|{subject}"
        return hmac.new(self._key, msg.encode(), hashlib.sha256).hexdigest()

    def issue(self, action: str, args: dict[str, Any], ttl_sec: float | None = None,
              subject: str = "") -> CapabilityToken:
        token_id = secrets.token_hex(12)
        canon = action.strip().lower()
        args_hash = self.hash_args(args)
        # Rounded to the precision that is signed, so the token survives a JSON round trip.
        expires_at = round(time.time() + (ttl_sec if ttl_sec is not None else self._default_ttl), 3)
        sig = self._sign(token_id, canon, args_hash, expires_at, subject)
        return CapabilityToken(token_id, canon, args_hash, expires_at, sig, subject)

    def consume(self, token: CapabilityToken, action: str, args: dict[str, Any],
                subject: str = "") -> tuple[bool, str]:
        """``subject`` is who is presenting the token, as the server works it out
        (never as the request claims it); a token issued to someone else fails
        its signature check."""
        # Signature first: an attacker must not learn anything from a forged token.
        expected = self._sign(token.token_id, token.action, token.args_hash, token.expires_at, subject)
        if not hmac.compare_digest(expected, token.signature):
            return False, "INVALID_SIGNATURE"
        if token.token_id in self._used:
            return False, "TOKEN_ALREADY_USED"
        if time.time() > token.expires_at:
            return False, "TOKEN_EXPIRED"
        if token.action != action.strip().lower():
            return False, "ACTION_MISMATCH"
        if not hmac.compare_digest(token.args_hash, self.hash_args(args)):
            return False, "ARGS_HASH_MISMATCH"
        self._used.add(token.token_id)
        return True, "OK"
