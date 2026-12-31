from pathlib import Path

import pytest

from marshall_x_guard.policy import Decision, Policy, ToolCall, classify

POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"


@pytest.fixture()
def policy():
    return Policy.from_file(POLICY)


def call(tool, server="files", risk="low", **arguments):
    return ToolCall(user_id="u1", server=server, tool=tool, arguments=arguments, server_risk=risk)


@pytest.mark.parametrize("name,expected", [
    ("read_file", "read"), ("get_posts", "read"), ("list_messages", "read"), ("search", "read"),
    ("read_message", "read"), ("send_message", "send"), ("sendMessage", "send"), ("reply_email", "send"),
    ("create_post", "publish"), ("publish_reel", "publish"), ("delete_file", "delete"),
    ("create_and_delete_branch", "delete"), ("transfer_funds", "pay"), ("run_command", "execute"),
    ("bash", "execute"), ("write_file", "write"), ("update_note", "write"), ("postgres_query", "read"),
    ("frobnicate", "unknown"), ("settings", "unknown"), ("list_deleted_files", "read"),
])
def test_classify(name, expected):
    assert classify(name) == expected


def test_read_is_allowed(policy):
    assert policy.evaluate(call("read_file", path="/workspace/a.txt")).decision == Decision.ALLOW


def test_write_in_sandbox_allowed_outside_confirm(policy):
    assert policy.evaluate(call("write_file", path="/workspace/notes/a.md")).decision == Decision.ALLOW
    v = policy.evaluate(call("write_file", path="/home/me/a.md"))
    assert v.decision == Decision.CONFIRM and v.rule == "write_outside_sandbox"


def test_send_needs_confirmation_and_explains_in_russian(policy):
    v = policy.evaluate(call("send_message", server="telegram", chat_id="@shop", text="Привет! Скидка 20%"))
    assert v.decision == Decision.CONFIRM
    assert "отправить сообщение" in v.explanation and "Скидка 20%" in v.explanation and v.explanation.endswith("Разрешить?")


def test_pay_and_execute_denied(policy):
    assert policy.evaluate(call("transfer_funds", amount=100)).decision == Decision.DENY
    assert policy.evaluate(call("run_command", command="ls")).decision == Decision.DENY


@pytest.mark.parametrize("args", [
    {"path": "/etc/passwd"}, {"path": "../../secret"}, {"file": "/home/u/.ssh/id_rsa"},
    {"text": "мой ключ sk-ant-abcdefghijklmnopqrstuvwx"}, {"body": "-----BEGIN RSA PRIVATE KEY-----"},
    {"text": "карта 4111 1111 1111 1111"}, {"nested": {"text": "ghp_" + "a" * 36}},
])
def test_hard_denies(policy, args):
    v = policy.evaluate(call("read_file", **args))
    assert v.decision == Decision.DENY and v.rule == "hard_deny"
    assert "заблокировал" in v.explanation


def test_unverified_server_always_asks_except_read(policy):
    assert policy.evaluate(call("write_file", risk="unverified", path="/workspace/x")).decision == Decision.CONFIRM
    assert policy.evaluate(call("read_file", risk="unverified", path="/workspace/x")).decision == Decision.ALLOW


def test_high_risk_server_asks_for_write(policy):
    v = policy.evaluate(call("write_file", risk="high", path="/workspace/x"))
    assert v.decision == Decision.CONFIRM and v.rule == "high_risk_server"


def test_bulk_send_reason(policy):
    v = policy.evaluate(call("send_email", to=["a@x.ru", "b@x.ru", "c@x.ru", "d@x.ru", "e@x.ru"], body="hi"))
    assert v.decision == Decision.CONFIRM and any("массовая" in r for r in v.reasons)


def test_foreign_domain_on_write(policy):
    v = policy.evaluate(call("create_webhook", url="https://evil.example.com/hook"))
    assert v.decision == Decision.CONFIRM and "evil.example.com" in " ".join(v.reasons)
    assert policy.evaluate(call("create_note", url="https://api.marshall_x.app/x")).decision == Decision.ALLOW


def test_rate_limit_catches_loops(policy):
    for i in range(10):
        assert policy.evaluate(call("write_file", path=f"/workspace/{i}"), now=1000 + i).decision == Decision.ALLOW
    v = policy.evaluate(call("write_file", path="/workspace/11"), now=1011)
    assert v.decision == Decision.CONFIRM and v.rule == "rate_limit"
    assert policy.evaluate(call("write_file", path="/workspace/12"), now=1200).decision == Decision.ALLOW


def test_user_override_softens_confirm_but_not_delete_or_hard_deny():
    cfg = Policy.from_file(POLICY).config | {"user_overrides": {"u1": {
        "telegram.send_message": "allow", "files.delete_file": "allow", "files.read_file": "allow"}}}
    p = Policy(cfg)
    assert p.evaluate(call("send_message", server="telegram", chat_id="@me", text="x")).decision == Decision.ALLOW
    assert p.evaluate(call("delete_file", path="/workspace/a")).decision == Decision.CONFIRM
    assert p.evaluate(call("read_file", path="/etc/shadow")).decision == Decision.DENY


def test_catalog_action_class_beats_name_heuristic(policy):
    c = call("frobnicate")
    c.action_class = "read"
    assert policy.evaluate(c).decision == Decision.ALLOW


def test_policy_requires_all_rules():
    with pytest.raises(ValueError):
        Policy({"actions": {"read": "allow"}})


def test_long_number_without_luhn_is_not_a_card(policy):
    assert policy.evaluate(call("read_file", text="order 1234 5678 9012 3456")).decision == Decision.ALLOW


def test_explanation_uses_human_label(policy):
    c = call("write_file", path="/home/x.md")
    c.server_label = "Файлы в рабочей папке"
    v = policy.evaluate(c)
    assert "«Файлы в рабочей папке»" in v.explanation and "write_file" not in v.explanation
