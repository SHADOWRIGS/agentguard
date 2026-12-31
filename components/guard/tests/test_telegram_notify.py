"""Подтверждения в Telegram: отправка, кнопки, привязка, защита вебхука. Без сети — Bot API подменён."""

from fastapi.testclient import TestClient

from marshall_x_guard.api import create_app
from marshall_x_guard.telegram_notify import TelegramError, TelegramLinks, TelegramNotifier

SECRET = "hook_secret-123"
OWNER_CHAT = 111
STRANGER = 999
SEND = {"user_id": "u", "server": "telegram", "tool": "send_message",
        "arguments": {"chat_id": "@shop", "text": "*Акция* <b>x</b>"}, "server_risk": "low"}


class FakeBot:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail
        self.next_id = 50

    def __call__(self, method, params):
        self.calls.append((method, params))
        if self.fail:
            raise TelegramError("down")
        if method == "getMe":
            return {"username": "marshall_x_bot"}
        if method == "sendMessage":
            self.next_id += 1
            return {"message_id": self.next_id, "chat": {"id": params["chat_id"]}}
        return {}

    def of(self, method):
        return [p for m, p in self.calls if m == method]


def confirm(c, approval_id, choice):
    """Click a button on the confirm page the way a browser does: with the page's CSRF field."""
    import re as _re

    page = c.get(f"/confirm/{approval_id}").text
    csrf = _re.search(r'name=csrf value="([^"]+)"', page).group(1)
    return c.post(f"/confirm/{approval_id}/{choice}", data={"csrf": csrf})


def setup(tmp_path, linked=True, fail=False, public="https://marshall-x.example"):
    bot = FakeBot(fail=fail)
    links = TelegramLinks(tmp_path / "links.json", static={"u": OWNER_CHAT} if linked else None)
    notifier = TelegramNotifier(bot, links, public_url=public, webhook_secret=SECRET)
    app = create_app(audit_path=str(tmp_path / "audit.jsonl"), api_token="", insecure_dev=True, telegram=notifier)
    return TestClient(app), bot, links


def press(client, approval_id, choice="a", presser=OWNER_CHAT, chat=OWNER_CHAT, chat_type="private",
          secret=SECRET, message_id=51):
    update = {"update_id": 1, "callback_query": {
        "id": "q1", "from": {"id": presser}, "data": f"nxg:{choice}:{approval_id}",
        "message": {"message_id": message_id, "chat": {"id": chat, "type": chat_type}}}}
    return client.post("/telegram/webhook", json=update, headers={"X-Telegram-Bot-Api-Secret-Token": secret})


def events(tmp_path):
    import json
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def test_confirm_sends_buttons_to_owner_without_markup(tmp_path):
    c, bot, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    assert r["decision"] == "confirm" and r["telegram"] is True
    [msg] = bot.of("sendMessage")
    assert msg["chat_id"] == OWNER_CHAT and "parse_mode" not in msg  # разметку агента не исполняем
    kb = msg["reply_markup"]["inline_keyboard"]
    assert kb[0][0]["callback_data"] == f"nxg:a:{r['approval_id']}" and kb[0][1]["callback_data"] == f"nxg:d:{r['approval_id']}"
    assert kb[1][0]["url"] == f"https://marshall-x.example/confirm/{r['approval_id']}"
    assert all(len(b["callback_data"].encode()) <= 64 for b in kb[0])
    # повтор того же действия до решения — второе сообщение не шлём
    c.post("/v1/evaluate", json=SEND)
    assert len(bot.of("sendMessage")) == 1
    notify = [e for e in events(tmp_path) if e["event"] == "notify"]
    assert len(notify) == 1 and notify[0]["data"]["result"] == "sent"
    # номер чата не в журнале (ни одним значением; подстрока "111" в хеше — не номер чата)
    def values(x):
        if isinstance(x, dict):
            for v in x.values():
                yield from values(v)
        elif isinstance(x, list):
            for v in x:
                yield from values(v)
        else:
            yield x
    assert all(v not in (OWNER_CHAT, str(OWNER_CHAT)) for e in events(tmp_path) for v in values(e))


def test_owner_approves_in_telegram_then_action_runs_once(tmp_path):
    c, bot, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    assert press(c, r["approval_id"]).status_code == 200
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "approved"
    [edit] = bot.of("editMessageText")
    assert edit["reply_markup"] == {"inline_keyboard": []} and "Разрешено" in edit["text"]
    assert bot.of("answerCallbackQuery")[0]["text"] == "Разрешено"
    assert c.post("/v1/evaluate", json=SEND).json()["rule"] == "approved_by_user"
    assert c.post("/v1/evaluate", json=SEND).json()["decision"] == "confirm"  # одноразово
    decision = [e for e in events(tmp_path) if e["event"] == "decision"]
    assert decision[0]["data"]["via"] == "telegram"


def test_deny_in_telegram(tmp_path):
    c, _, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    press(c, r["approval_id"], choice="d")
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "denied"
    assert c.post("/v1/evaluate", json=SEND).json()["decision"] == "confirm"


def test_only_owner_in_private_chat_can_press(tmp_path):
    c, bot, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    aid = r["approval_id"]
    press(c, aid, presser=STRANGER)                                       # чужой нажал в чате владельца
    press(c, aid, presser=OWNER_CHAT, chat=-100500, chat_type="group")    # переслали в группу
    press(c, aid, presser=STRANGER, chat=STRANGER)                        # чужой в своём чате
    assert c.get(f"/v1/approvals/{aid}").json()["status"] == "pending"
    assert all(a["text"] == "Эта кнопка не для вас." for a in bot.of("answerCallbackQuery"))
    assert bot.of("editMessageText") == []


def test_linked_user_cannot_decide_someone_elses_request(tmp_path):
    bot = FakeBot()
    links = TelegramLinks(None, static={"u": OWNER_CHAT, "v": 222})
    c = TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), api_token="", insecure_dev=True,
                              telegram=TelegramNotifier(bot, links, webhook_secret=SECRET)))
    r = c.post("/v1/evaluate", json=SEND).json()  # запрос человека u
    press(c, r["approval_id"], presser=222, chat=222)
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "pending"


def test_webhook_requires_secret(tmp_path):
    c, _, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    assert press(c, r["approval_id"], secret="").status_code == 404
    assert press(c, r["approval_id"], secret="wrong").status_code == 404
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "pending"


def test_webhook_off_without_bot_or_secret(tmp_path):
    plain = TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), api_token="", insecure_dev=True, telegram=None))
    assert plain.post("/telegram/webhook", json={}, headers={"X-Telegram-Bot-Api-Secret-Token": ""}).status_code == 404
    no_secret = TelegramNotifier(FakeBot(), TelegramLinks(None), webhook_secret="")
    c = TestClient(create_app(audit_path=str(tmp_path / "b.jsonl"), api_token="", insecure_dev=True, telegram=no_secret))
    assert c.post("/telegram/webhook", json={}, headers={"X-Telegram-Bot-Api-Secret-Token": ""}).status_code == 404


def test_expired_button_does_nothing(tmp_path):
    bot = FakeBot()
    notifier = TelegramNotifier(bot, TelegramLinks(None, static={"u": OWNER_CHAT}), webhook_secret=SECRET)
    c = TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), api_token="", insecure_dev=True, approval_ttl=-1, telegram=notifier))
    r = c.post("/v1/evaluate", json=SEND).json()
    press(c, r["approval_id"])
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "expired"
    assert "Время вышло" in bot.of("editMessageText")[0]["text"]


def test_bad_callback_data_and_unknown_id(tmp_path):
    c, bot, _ = setup(tmp_path)
    upd = {"callback_query": {"id": "q", "from": {"id": OWNER_CHAT}, "data": "nxg:x:../../etc",
                              "message": {"message_id": 1, "chat": {"id": OWNER_CHAT, "type": "private"}}}}
    assert c.post("/telegram/webhook", json=upd, headers={"X-Telegram-Bot-Api-Secret-Token": SECRET}).status_code == 200
    press(c, "unknownid12345")
    texts = [a["text"] for a in bot.of("answerCallbackQuery")]
    assert texts == ["Неизвестная кнопка.", "Запрос не найден."]


def test_web_decision_removes_telegram_buttons(tmp_path):
    c, bot, _ = setup(tmp_path)
    r = c.post("/v1/evaluate", json=SEND).json()
    confirm(c, r["approval_id"], "deny")
    [edit] = bot.of("editMessageText")
    assert edit["message_id"] == 51 and "Запрещено" in edit["text"]


def test_unlinked_user_gets_link_on_confirm_page_and_links_once(tmp_path):
    c, bot, links = setup(tmp_path, linked=False)
    r = c.post("/v1/evaluate", json=SEND).json()
    assert "telegram" not in r and bot.of("sendMessage") == []  # не привязан — только ссылка в чате
    page = c.get(r["confirm_url"]).text
    assert "https://t.me/marshall_x_bot?start=" in page
    code = page.split("start=")[1].split('"')[0]

    def start(chat, text):
        upd = {"message": {"chat": {"id": chat, "type": "private"}, "from": {"id": chat}, "text": text}}
        return c.post("/telegram/webhook", json=upd, headers={"X-Telegram-Bot-Api-Secret-Token": SECRET})

    start(OWNER_CHAT, f"/start {code}")
    assert links.chat_for("u") == OWNER_CHAT
    assert "Готово" in bot.of("sendMessage")[-1]["text"]
    start(STRANGER, f"/start {code}")                   # код одноразовый
    assert links.user_for_chat(STRANGER) is None
    assert "Присылать" not in c.get(r["confirm_url"]).text  # уже привязан — ссылку не показываем
    # привязка переживает перезапуск
    assert TelegramLinks(tmp_path / "links.json").chat_for("u") == OWNER_CHAT
    start(OWNER_CHAT, "/stop")
    assert links.chat_for("u") is None


def test_link_code_rules(tmp_path):
    links = TelegramLinks(None)
    code = links.new_code("u", now=0)
    assert links.redeem(code, OWNER_CHAT, now=601) is None             # 10 минут прошли
    code = links.new_code("u", now=0)
    assert links.redeem(code, -100500, now=1) is None                   # группа — нельзя
    assert links.redeem(code, OWNER_CHAT, now=1) == "u"
    other = links.new_code("u", now=2)
    assert links.redeem(other, STRANGER, now=3) is None                 # занятую привязку не перехватить
    v = links.new_code("v", now=2)
    assert links.redeem(v, OWNER_CHAT, now=3) is None                   # один чат — один человек
    assert TelegramLinks.parse_static("u:111, v:-5, bad, w:abc, x:7") == {"u": 111, "x": 7}


def test_telegram_down_does_not_break_guard(tmp_path):
    c, _, _ = setup(tmp_path, fail=True)
    r = c.post("/v1/evaluate", json=SEND)
    assert r.status_code == 200 and r.json()["decision"] == "confirm"
    assert [e for e in events(tmp_path) if e["event"] == "notify"][0]["data"]["result"] == "error"
    assert "Присылать" not in c.get(r.json()["confirm_url"]).text  # бот не ответил — ссылку не строим


def test_set_webhook_params(tmp_path):
    bot = FakeBot()
    n = TelegramNotifier(bot, TelegramLinks(None), public_url="https://marshall-x.example/", webhook_secret=SECRET)
    n.set_webhook()
    [p] = bot.of("setWebhook")
    assert p["url"] == "https://marshall-x.example/telegram/webhook" and p["secret_token"] == SECRET
    assert p["allowed_updates"] == ["message", "callback_query"]
    import pytest
    with pytest.raises(TelegramError):
        TelegramNotifier(bot, TelegramLinks(None), public_url="http://x", webhook_secret=SECRET).set_webhook()
