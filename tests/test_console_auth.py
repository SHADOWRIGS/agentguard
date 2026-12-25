"""The HTML console must not bypass API-key protection."""

import pytest
from fastapi.testclient import TestClient

from marshalix.config import Settings
from marshalix.gateway import auth
from marshalix.gateway.app import app

ROUTES = [
    ("GET", "/"), ("GET", "/cases/new"), ("POST", "/cases"),
    ("GET", "/cases/x"), ("POST", "/cases/x/replay"), ("GET", "/cases/x/export"),
]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(auth, "get_settings", lambda: Settings(api_keys=("k1",)))
    return TestClient(app)


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_console_requires_login(client, method, path):
    assert client.request(method, path).status_code == 401
    assert client.request(method, path, auth=("me", "wrong")).status_code == 401


def test_console_opens_with_key(client):
    assert client.get("/", auth=("me", "k1")).status_code == 200
