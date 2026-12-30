"""The console and the data behind it must not bypass API-key protection."""

import json

import pytest
from fastapi.testclient import TestClient

from marshall_x.config import Settings
from marshall_x.gateway import app as gateway
from marshall_x.gateway import auth, deps
from marshall_x.gateway.app import app

ROUTES = [
    ("GET", "/"), ("GET", "/cases/x"), ("GET", "/api/cases"), ("POST", "/api/cases/x/replay"),
    ("GET", "/api/cases/x/export"), ("GET", "/api/journal"), ("GET", "/api/journal/verify"),
    ("GET", "/api/inventory"), ("GET", "/api/kill-switch"), ("POST", "/api/kill-switch"),
]
CASE = {"intent": "revoke_token", "input": {
    "auth_log": {"failed_attempts": 2}, "geoip": {"countries_10min": 2, "distance_km": 3000},
    "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}}


@pytest.fixture
def use(monkeypatch):
    def configure(**settings):
        value = Settings(**settings)
        monkeypatch.setattr(auth, "get_settings", lambda: value)
        monkeypatch.setattr(gateway, "get_settings", lambda: value)
        deps.reset_all()
        return TestClient(app)
    yield configure
    deps.reset_all()


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_console_requires_login(use, method, path):
    client = use(api_keys=("k1",))
    assert client.request(method, path).status_code == 401
    assert client.request(method, path, auth=("me", "wrong")).status_code == 401
    assert client.request(method, path, auth=("me", "ключ")).status_code == 401


def test_login_opens_the_page_and_its_data(use):
    client = use(api_keys=("k1",))
    page = client.get("/", auth=("me", "k1"))
    assert page.status_code == 200
    assert "script-src 'self'" in page.headers["content-security-policy"]
    for name in ("console.js", "console.css", "mark.svg"):
        assert client.get(f"/console/{name}").status_code == 200
    assert client.get("/api/cases", auth=("me", "k1")).json() == []


def test_page_has_nothing_inline():
    # The content security policy would silently switch inline code off.
    page = (gateway._CONSOLE_DIR / "index.html").read_text()
    assert "<style" not in page and " style=" not in page and "onclick" not in page
    assert "innerHTML" not in (gateway._CONSOLE_DIR / "console.js").read_text()


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_another_site_cannot_use_the_saved_login(use, site):
    client = use()
    headers = {"Sec-Fetch-Site": site}
    stop = client.post("/api/kill-switch", json={"reason": "x"}, headers=headers)
    assert stop.status_code == 403
    assert client.get("/api/kill-switch").json() == {"active": False}


def test_human_answer_shows_in_the_list(use):
    client = use()
    waiting = client.post("/api/cases", json=CASE).json()["case_id"]
    row = client.get("/api/cases").json()[0]
    assert (row["human"], row["matched_rule"]) == ("waiting", "no_rule_matched")
    client.post(f"/api/approvals/{waiting}", json={"approved": False, "note": "no"})
    assert client.get("/api/cases").json()[0]["human"] == "refused"


def test_journal_reports_tampering(use):
    client = use()
    client.post("/api/cases", json=CASE)
    good = client.get("/api/journal/verify").json()
    assert good["valid"] and good["records"] == len(client.get("/api/journal").json())
    db = deps.get_vault()._conn
    db.execute("DROP TRIGGER vault_no_update")
    db.execute("UPDATE vault SET payload = replace(payload, 'revoke_token', 'changed')")
    assert client.get("/api/journal/verify").json()["valid"] is False


def test_tenants_do_not_see_each_other(use):
    client = use(api_keys=("a", "b"), tenant_keys={"a": "t1", "b": "t2"})
    client.post("/api/cases", json=CASE, headers={"X-API-Key": "a"})
    for path in ("/api/cases", "/api/approvals", "/api/journal"):
        assert client.get(path, headers={"X-API-Key": "a"}).json(), path
        assert client.get(path, headers={"X-API-Key": "b"}).json() == [], path
    assert "records" not in client.get("/api/journal/verify", headers={"X-API-Key": "b"}).json()


def test_inventory(use, tmp_path):
    assert use().get("/api/inventory").json() == {"available": False}
    file = tmp_path / "agents.json"
    file.write_text(json.dumps({"agents": [{"name": "svc-kyc"}], "coverage": {}}))
    data = use(inventory_path=str(file)).get("/api/inventory").json()
    assert data["available"] and data["agents"][0]["name"] == "svc-kyc"
    scoped = use(api_keys=("a",), tenant_keys={"a": "t1"}, inventory_path=str(file))
    assert scoped.get("/api/inventory", headers={"X-API-Key": "a"}).json() == {"available": False}
