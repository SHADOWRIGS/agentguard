import secrets

import pytest


@pytest.fixture(autouse=True)
def _audit_key(monkeypatch):
    # The Guard refuses to start without an audit checkpoint key (fail closed);
    # tests run with a fresh random one unless they unset it on purpose.
    monkeypatch.setenv("MARSHALL_X_GUARD_AUDIT_KEY", secrets.token_hex(32))
    monkeypatch.delenv("MARSHALL_X_GUARD_AUDIT_BOOTSTRAP", raising=False)
