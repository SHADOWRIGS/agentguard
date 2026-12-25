"""H1 / audit F-02: live mode must use the configured signing key and refuse
insecure defaults (built-in dev key, or an open API with no keys)."""

from __future__ import annotations

import pytest

from marshalix import config as cfg
from marshalix.config import DEFAULT_SIGNING_KEY, Settings, assert_live_mode_secure
from marshalix.gateway import deps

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
    assert_live_mode_secure(
        Settings(dry_run=False, signing_key="real-secret", api_keys=("k",))
    )


# --- executor wiring ---

@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_executor_uses_configured_signing_key(monkeypatch):
    monkeypatch.setenv("MARSHALIX_SIGNING_KEY", "my-real-secret")
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    assert deps.get_executor().signing_key == b"my-real-secret"


def test_executor_refuses_live_with_default_key(monkeypatch):
    monkeypatch.setenv("MARSHALIX_DRY_RUN", "false")
    monkeypatch.setenv("MARSHALIX_API_KEYS", "k1")
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    # signing key left as the built-in default
    cfg._settings = None
    deps.reset_all()
    with pytest.raises(RuntimeError):
        deps.get_executor()
