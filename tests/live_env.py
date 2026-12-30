"""A live-mode (MARSHALL_X_DRY_RUN=false) environment that passes the fail-closed
startup guard: random symmetric key, random Ed25519 seed, durable file vault.

Live mode refuses hmac, :memory: and template keys (audit 2026-12-28 SEC-01), so
tests that exercise live behaviour use this instead of hand-written weak values.
"""

from __future__ import annotations

import os
import secrets
import tempfile


def live_settings_env() -> dict[str, str]:
    vault_dir = tempfile.mkdtemp(prefix="marshall-x-live-test-")
    return {
        "MARSHALL_X_DRY_RUN": "false",
        "MARSHALL_X_SIGNING_KEY": secrets.token_hex(32),
        "MARSHALL_X_SIGNING_ALGO": "ed25519",
        "MARSHALL_X_ED25519_PRIVATE_KEY": secrets.token_bytes(32).hex(),
        "MARSHALL_X_VAULT_PATH": os.path.join(vault_dir, "vault.db"),
    }


def set_live_env(monkeypatch) -> None:
    for k, v in live_settings_env().items():
        monkeypatch.setenv(k, v)


def live_settings(**overrides):
    """A Settings object that passes assert_live_mode_secure, with overrides."""
    from marshall_x.config import Settings

    env = live_settings_env()
    base = {
        "dry_run": False,
        "signing_key": env["MARSHALL_X_SIGNING_KEY"],
        "signing_algo": "ed25519",
        "ed25519_private_key": env["MARSHALL_X_ED25519_PRIVATE_KEY"],
        "vault_path": env["MARSHALL_X_VAULT_PATH"],
        "api_keys": ("k",),
    }
    base.update(overrides)
    return Settings(**base)
