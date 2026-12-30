"""H1 / audit F-02: live mode must use the configured signing key and refuse
insecure defaults (built-in dev key, or an open API with no keys)."""

from __future__ import annotations

import pytest

from marshall_x import config as cfg
from marshall_x.config import DEFAULT_SIGNING_KEY, Settings, assert_live_mode_secure
from marshall_x.gateway import deps
from tests.live_env import live_settings

# --- the fail-closed guard ---

def test_dry_run_always_allowed():
    assert_live_mode_secure(Settings(dry_run=True))  # no raise


def test_live_default_key_refused():
    with pytest.raises(RuntimeError, match="dev key"):
        assert_live_mode_secure(
            Settings(dry_run=False, signing_key=DEFAULT_SIGNING_KEY, api_keys=("k",))
        )


def test_live_empty_api_keys_refused():
    with pytest.raises(RuntimeError, match="API_KEYS"):
        assert_live_mode_secure(
            Settings(dry_run=False, signing_key="real-secret", api_keys=())
        )


def test_live_secure_config_ok():
    assert_live_mode_secure(live_settings())  # no raise


# --- audit 2026-12-28 SEC-01: template keys, hmac and :memory: in live mode ---

@pytest.mark.parametrize("key", [
    "change-me-in-production",                              # .env.example / compose
    "CHANGE-ME-strong-prod-signing-key-0123456789abcdef",   # bank-stand compose
    "replace-me-with-a-long-random-value-0123456789",
    "a-real-production-secret",                             # < 32 bytes
    "a" * 64,                                               # not random
])
def test_live_weak_or_template_signing_key_refused(key):
    with pytest.raises(RuntimeError, match="MARSHALL_X_SIGNING_KEY"):
        assert_live_mode_secure(live_settings(signing_key=key))


def test_live_hmac_decision_signing_refused():
    with pytest.raises(RuntimeError, match="ed25519"):
        assert_live_mode_secure(live_settings(signing_algo="hmac"))


@pytest.mark.parametrize("path", [":memory:", "", "  :memory:  "])
def test_live_memory_vault_refused(path):
    with pytest.raises(RuntimeError, match="VAULT_PATH"):
        assert_live_mode_secure(live_settings(vault_path=path))


def test_live_low_entropy_ed25519_seed_refused():
    with pytest.raises(RuntimeError, match="hand-typed"):
        assert_live_mode_secure(live_settings(ed25519_private_key="11" * 32))


def test_live_each_problem_is_reported():
    with pytest.raises(RuntimeError) as exc:
        assert_live_mode_secure(Settings(dry_run=False, api_keys=("k",)))
    msg = str(exc.value)
    for needle in ("ed25519", "VAULT_PATH", "dev key"):
        assert needle in msg


# --- executor wiring ---

@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_executor_uses_configured_signing_key(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_SIGNING_KEY", "my-real-secret")
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    assert deps.get_executor().signing_key == b"my-real-secret"


def test_executor_refuses_live_with_default_key(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_DRY_RUN", "false")
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "k1")
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    # signing key left as the built-in default
    cfg._settings = None
    deps.reset_all()
    with pytest.raises(RuntimeError):
        deps.get_executor()
