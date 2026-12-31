"""Prometheus metrics endpoint and alert rules."""

from pathlib import Path

import yaml

from marshall_x.observability import METRICS, Metrics
from tests.test_runtime_gateway import SAFE_PAY, _eval, gw  # noqa: F401


def test_metrics_endpoint(gw, monkeypatch):  # noqa: F811
    METRICS.reset()
    d = _eval(gw, "payment.transfer", SAFE_PAY)
    body = {"case_id": d["case_id"], "agent_id": "bot-1", "action": "payment.transfer", "args": SAFE_PAY,
            **d["capability_token"]}
    gw.post("/v1/execute", json=body)
    gw.post("/v1/execute", json=body)  # replay
    _eval(gw, "payment.transfer", {"payment_ctx": {**SAFE_PAY["payment_ctx"], "iban_homoglyph": True}})
    text = gw.get("/metrics").text
    assert 'marshall_x_decisions_total{verdict="ALLOW",tenant="default"} 1' in text
    assert 'marshall_x_execute_total{result="replay"} 1' in text and 'result="ok"} 1' in text
    assert "marshall_x_evaluate_seconds_count 2" in text and "marshall_x_vault_entries" in text
    assert "bot-1" not in text and "iban" not in text  # no ids or arguments in labels
    monkeypatch.setenv("MARSHALL_X_METRICS_TOKEN", "m" * 32)
    assert gw.get("/metrics").status_code == 401
    assert gw.get("/metrics", headers={"Authorization": "Bearer " + "m" * 32}).status_code == 200


def test_rule_label_cardinality_is_bounded():
    m = Metrics()
    for i in range(2000):
        m.decision("DENY", "default", f'R{i}"}} evil')
    text = m.render()
    assert text.count("marshall_x_rule_hits_total{") <= 501 and '"}} evil' not in text


def test_alert_rules_parse():
    doc = yaml.safe_load(Path("deploy/prometheus/marshall-x-alerts.yml").read_text())
    names = {r["alert"] for g in doc["groups"] for r in g["rules"]}
    assert {"MarshallXDecisionLatencyP99High", "MarshallXTokenReplay", "MarshallXGatewayDown"} <= names
