"""Тесты эстафеты: пороги 90/95%, бриф, передача, сверка, защита путей. API — моки."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import relay_core as rc

HANDOFF = """# HANDOFF

## Цель

Сделать модуль X.

## Следующий шаг

Написать файл src/x.py с функцией add.

## Сделано

- старт

## Решения пользователя (нарушать нельзя)

- В main не сливать.

## Заметки уходящей модели

—

## Журнал передач

- создан
"""


# --------------------------------------------------------------------------- helpers


def git(root: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path: pathlib.Path) -> rc.Repo:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "relay/test")
    git(root, "config", "user.email", "t@example.com")
    git(root, "config", "user.name", "t")
    (root / "HANDOFF.md").write_text(HANDOFF, encoding="utf-8")
    (root / "README.md").write_text("readme", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init")
    return rc.Repo(root)


def cfg(budgets: dict[str, int] | None = None, **kw) -> rc.Config:
    b = {"grok": 1000, "deepseek": 1000, "gemini": 1000, **(budgets or {})}
    models = {n: rc.ModelCfg(n, f"{n.upper()}_KEY", f"https://{n}.test/v1", n, b[n]) for n in b}
    c = rc.Config(order=["grok", "deepseek", "gemini"], models=models,
                  protected=(".git/", ".github/", ".env", "HANDOFF.md", "tools/relay/", "demos/"), **kw)
    c.validate()
    return c


class FakeModel:
    """Отвечает по сценарию. Элемент сценария: (ответ, токены). Ответ — dict, функция
    от сообщений или ('http', код, тело)."""

    def __init__(self, script):
        self.script = list(script)
        self.calls: list[list[dict]] = []

    def transport(self, url, headers, body, timeout):
        messages = json.loads(body)["messages"]
        self.calls.append(messages)
        if not self.script:
            raise AssertionError(f"лишний вызов {url}: {messages[-1]['content'][:200]}")
        item, tokens = self.script.pop(0)
        if isinstance(item, tuple) and item[0] == "http":
            return item[1], item[2].encode()
        content = item(messages) if callable(item) else item
        text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
        return 200, json.dumps({"choices": [{"message": {"content": text}}],
                                "usage": {"total_tokens": tokens}}).encode()


def clients(c: rc.Config, fakes: dict[str, FakeModel]) -> dict[str, rc.ModelClient]:
    return {n: rc.ModelClient(c.models[n], "k", f.transport, sleep=lambda s: None)
            for n, f in fakes.items()}


def resume_ok(messages):
    text = messages[-1]["content"]
    hid = re.search(r"\(id ([0-9a-f]{12})\)", text).group(1)
    nxt = text.split("## Следующий шаг", 1)[1].split("##", 1)[0].strip()
    return {"handoff_id": hid, "resume_from": nxt, "first_action": "Открываю src/x.py и пишу тест"}


def make_relay(repo, c, fakes, ledger=None):
    out: list[str] = []
    led = ledger or rc.Ledger(repo.root / ".relay" / "usage.json")
    return rc.Relay(c, repo, led, clients(c, fakes), out=out.append), out


WRITE_X = {"action": "write", "files": [{"path": "src/x.py", "content": "def add(a, b):\n    return a + b\n"}],
           "summary": "модуль x", "next_step": "Написать тесты для add в tests/test_x.py",
           "milestone": True}


# --------------------------------------------------------------------------- thresholds


def test_decide_thresholds(tmp_path):
    c = cfg()
    m = c.models["grok"]
    led = rc.Ledger(tmp_path / "u.json")
    led.add("grok", 100)
    assert rc.decide(led, m, c, brief_written=False) == "work"
    led.add("grok", 800)  # 900 = 90%, последний вызов 800 → прогноз 1700 > 95%
    assert rc.decide(led, m, c, brief_written=False) == "handover"


def test_decide_brief_at_90_then_work_then_handover_at_95(tmp_path):
    c = cfg()
    m = c.models["grok"]
    led = rc.Ledger(tmp_path / "u.json")
    for _ in range(90):
        led.add("grok", 10)  # 900 токенов = 90%, вызовы мелкие: прогноз 910 < 950
    assert rc.decide(led, m, c, brief_written=False) == "brief"
    assert rc.decide(led, m, c, brief_written=True) == "work"
    for _ in range(4):
        led.add("grok", 10)  # 940 + прогноз 10 = 950 → 95%
    assert rc.decide(led, m, c, brief_written=True) == "handover"


def test_ledger_persists_between_runs(tmp_path):
    led = rc.Ledger(tmp_path / "u.json")
    led.add("deepseek", 123)
    assert rc.Ledger(tmp_path / "u.json").used("deepseek") == 123


def test_budget_override_and_bad_config(tmp_path):
    p = pathlib.Path(rc.__file__).with_name("relay.toml")
    c = rc.load_config(p, {"grok": 42})
    assert c.models["grok"].budget_tokens == 42
    assert c.handoff_mode == "milestone"
    with pytest.raises(rc.ConfigError):
        rc.parse_budget_args(["grok:5"])
    with pytest.raises(rc.ConfigError):
        rc.load_config(p, {"nope": 1})
    with pytest.raises(rc.ConfigError):
        cfg(brief_at=0.96, handover_at=0.95)


# --------------------------------------------------------------------------- handoff


def test_handoff_sections_and_id(repo):
    h = rc.Handoff(repo.root / "HANDOFF.md")
    hid = h.handoff_id()
    assert h.next_step().startswith("Написать файл src/x.py")
    h.set_section(rc.SEC_NEXT, "Другой шаг")
    assert h.next_step() == "Другой шаг"
    assert h.section("Решения пользователя") == "- В main не сливать."
    assert h.handoff_id() != hid
    h.add_done(["a", "b", "c"], keep=2)
    assert h.section(rc.SEC_DONE).splitlines() == ["- b", "- c"]


def test_same_step():
    assert rc.same_step("Написать файл `src/x.py` с функцией add.", "Написать файл src/x.py с функцией add.")
    assert not rc.same_step("Переписать README", "Написать файл src/x.py с функцией add.")
    assert not rc.same_step("", "что-то")


# --------------------------------------------------------------------------- safety


@pytest.mark.parametrize("bad", ["../x", "/etc/passwd", ".git/config", ".env", "sub/.env.local",
                                 "HANDOFF.md", "tools/relay/relay.py", "demos/stand.yaml",
                                 ".github/workflows/x.yml", ""])
def test_safe_path_rejects_on_write(repo, bad):
    with pytest.raises(PermissionError):
        rc.safe_path(repo.root, bad, cfg().protected, write=True)


def test_safe_path_symlink_escape(repo, tmp_path):
    (repo.root / "link").symlink_to(tmp_path)
    with pytest.raises(PermissionError):
        rc.safe_path(repo.root, "link/evil.py", cfg().protected, write=True)


def test_safe_path_read_allows_handoff_but_not_env(repo):
    assert rc.safe_path(repo.root, "HANDOFF.md", cfg().protected, write=False).name == "HANDOFF.md"
    with pytest.raises(PermissionError):
        rc.safe_path(repo.root, ".env", cfg().protected, write=False)


def test_parse_json_fenced_and_garbage():
    assert rc.parse_json('Вот:\n```json\n{"action": "done"}\n```') == {"action": "done"}
    with pytest.raises(ValueError):
        rc.parse_json("нет json")


# --------------------------------------------------------------------------- client


def test_client_402_is_quota():
    c = cfg()
    f = FakeModel([(("http", 402, '{"error":"Insufficient Balance"}'), 0)])
    with pytest.raises(rc.QuotaExhausted):
        clients(c, {"deepseek": f})["deepseek"].chat([{"role": "user", "content": "x"}])


def test_client_retries_5xx_then_ok():
    c = cfg()
    f = FakeModel([(("http", 503, "busy"), 0), ({"action": "done"}, 7)])
    text, tokens = clients(c, {"grok": f})["grok"].chat([{"role": "user", "content": "x"}])
    assert json.loads(text) == {"action": "done"} and tokens == 7


def test_client_429_quota_words():
    c = cfg()
    f = FakeModel([(("http", 429, "You exceeded your current quota"), 0)])
    with pytest.raises(rc.QuotaExhausted):
        clients(c, {"gemini": f})["gemini"].chat([{"role": "user", "content": "x"}])


# --------------------------------------------------------------------------- full relay


def test_full_relay_brief_at_90_handover_at_95_and_sync_check(repo):
    c = cfg()
    led = rc.Ledger(repo.root / ".relay" / "usage.json")
    for _ in range(44):
        led.add("grok", 20)  # 880 = 88%, вызовы по 20 токенов
    grok = FakeModel([
        (WRITE_X, 20),                                        # 90%: веха, дальше бриф
        ({"done": ["модуль x готов"], "next_step": "Написать тесты для add в tests/test_x.py",
          "notes": "add без проверок типов"}, 20),            # 92%: бриф записан
        ({"action": "read", "paths": ["src/x.py"]}, 20),      # 94% + прогноз 20 = 96% → передача
        ({"match": True, "reason": "продолжает с тестов"}, 10),  # сверка передачи
    ])
    deepseek = FakeModel([
        (resume_ok, 50),
        ({"action": "write", "files": [{"path": "tests/test_x.py", "content": "def test_add(): pass\n"}],
          "summary": "тест add", "next_step": "Готово", "milestone": True}, 50),
        ({"action": "done", "summary": "модуль и тест", "next_step": "Нет"}, 10),
    ])
    relay, out = make_relay(repo, c, {"grok": grok, "deepseek": deepseek}, led)
    res = relay.run("grok")

    assert res.status == "done" and res.exit_code == 0, out
    assert (repo.root / "src/x.py").exists() and (repo.root / "tests/test_x.py").exists()
    h = rc.Handoff(repo.root / "HANDOFF.md")
    assert "add без проверок типов" in h.section(rc.SEC_NOTES)
    log = h.section(rc.SEC_LOG)
    assert "grok: бриф на 90%" in log and "grok → deepseek: передача сверена" in log
    # следующая модель получила свежий бриф с шагом, который записала уходящая
    resume_prompt = deepseek.calls[0][-1]["content"]
    assert "Написать тесты для add в tests/test_x.py" in resume_prompt
    # сверку делала уходящая модель и видела ожидаемый шаг
    assert "Написать тесты для add" in grok.calls[-1][-1]["content"]
    assert git(repo.root, "rev-parse", "--abbrev-ref", "HEAD") == "relay/test"
    # бриф записан до чтения, передача — после: порядок порогов 90% → 95%
    assert log.index("бриф на 90%") < log.index("передача сверена")
    assert led.used("grok") >= 940
    assert not grok.script and not deepseek.script


def test_mismatch_wrong_step_stops_and_tells_user(repo):
    c = cfg({"grok": 100})

    def wrong(messages):
        r = resume_ok(messages)
        r["resume_from"] = "Переписать весь README с нуля"
        return r

    grok = FakeModel([({"done": [], "next_step": "Написать файл src/x.py с функцией add.",
                        "notes": ""}, 1)])
    deepseek = FakeModel([(wrong, 10)])
    led = rc.Ledger(repo.root / ".relay" / "usage.json")
    led.add("grok", 96)  # уже за 95%
    relay, out = make_relay(repo, c, {"grok": grok, "deepseek": deepseek}, led)
    res = relay.run("grok")
    assert res.status == "mismatch" and res.exit_code == 3
    assert "не с того шага" in res.message
    assert (repo.root / ".relay" / "STOP.md").exists()
    assert any("ЭСТАФЕТА ОСТАНОВЛЕНА" in line for line in out)
    assert not (repo.root / "src").exists()
    assert "СТОП" in rc.Handoff(repo.root / "HANDOFF.md").section(rc.SEC_LOG)


def test_mismatch_wrong_handoff_id(repo):
    c = cfg({"grok": 100})

    def stale(messages):
        r = resume_ok(messages)
        r["handoff_id"] = "000000000000"
        return r

    grok = FakeModel([({"done": [], "next_step": "Написать файл src/x.py с функцией add.",
                        "notes": ""}, 1)])
    led = rc.Ledger(repo.root / ".relay" / "usage.json")
    led.add("grok", 96)
    relay, _ = make_relay(repo, c, {"grok": grok, "deepseek": FakeModel([(stale, 10)])}, led)
    res = relay.run("grok")
    assert res.exit_code == 3 and "не тот бриф" in res.message


def test_outgoing_model_rejects_start_point(repo):
    c = cfg({"grok": 100})
    grok = FakeModel([({"done": [], "next_step": "Написать файл src/x.py с функцией add.",
                        "notes": ""}, 1),
                      ({"match": False, "reason": "пропускает функцию add"}, 1)])
    led = rc.Ledger(repo.root / ".relay" / "usage.json")
    led.add("grok", 96)
    relay, _ = make_relay(repo, c, {"grok": grok, "deepseek": FakeModel([(resume_ok, 10)])}, led)
    res = relay.run("grok")
    assert res.exit_code == 3 and "пропускает функцию add" in res.message


def test_provider_quota_mid_work_auto_brief_and_backup_verifier(repo):
    c = cfg()
    grok = FakeModel([(("http", 402, "insufficient balance"), 0)])
    deepseek = FakeModel([(resume_ok, 10), ({"action": "done", "summary": "ok"}, 10)])
    gemini = FakeModel([({"match": True, "reason": "тот же шаг"}, 5)])
    relay, out = make_relay(repo, c, {"grok": grok, "deepseek": deepseek, "gemini": gemini})
    res = relay.run("grok")
    assert res.status == "done", out
    h = rc.Handoff(repo.root / "HANDOFF.md")
    assert "автобриф" in h.section(rc.SEC_LOG)
    assert "grok → deepseek: передача сверена (gemini" in h.section(rc.SEC_LOG)


def test_write_to_protected_path_is_rejected_not_committed(repo):
    c = cfg()
    grok = FakeModel([
        ({"action": "write", "files": [{"path": "HANDOFF.md", "content": "взлом"}],
          "summary": "x", "milestone": True}, 10),
        ({"action": "done", "summary": "ok"}, 10),
    ])
    relay, _ = make_relay(repo, c, {"grok": grok})
    relay.run("grok")
    assert "взлом" not in (repo.root / "HANDOFF.md").read_text()
    assert "отклонено" in grok.calls[1][-1]["content"]


def test_milestone_mode_does_not_touch_handoff_on_small_steps(repo):
    c = cfg()
    small = dict(WRITE_X, milestone=False, next_step="не должен попасть")
    grok = FakeModel([(small, 10), ({"action": "done", "summary": "ok"}, 10)])
    relay, _ = make_relay(repo, c, {"grok": grok})
    relay.run("grok")
    assert rc.Handoff(repo.root / "HANDOFF.md").next_step().startswith("Написать файл src/x.py")


def test_every_n_mode_updates_handoff(repo):
    c = cfg(handoff_mode="every_n", handoff_every_n=1)
    small = dict(WRITE_X, milestone=False, next_step="Шаг из every_n")
    grok = FakeModel([(small, 10), ({"action": "done", "summary": "ok"}, 10)])
    relay, _ = make_relay(repo, c, {"grok": grok})
    relay.run("grok")
    assert "модуль x" in rc.Handoff(repo.root / "HANDOFF.md").section(rc.SEC_DONE)


def test_no_next_model_stops_with_message(repo):
    c = cfg({"grok": 100})
    grok = FakeModel([({"done": [], "next_step": "x", "notes": ""}, 1)])
    led = rc.Ledger(repo.root / ".relay" / "usage.json")
    led.add("grok", 96)
    relay, _ = make_relay(repo, c, {"grok": grok}, led)
    res = relay.run("grok")
    assert res.exit_code == 4 and "нет модели" in res.message


def test_blocked_asks_user(repo):
    c = cfg()
    grok = FakeModel([({"action": "blocked", "reason": "нужен доступ к Splunk"}, 10)])
    relay, _ = make_relay(repo, c, {"grok": grok})
    res = relay.run("grok")
    assert res.exit_code == 2 and "Splunk" in res.message


def test_push_refuses_main(repo):
    git(repo.root, "switch", "-q", "-c", "main")
    with pytest.raises(RuntimeError):
        repo.push()
