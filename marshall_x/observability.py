"""Prometheus metrics for the runtime gateway, with no extra dependency.

``GET /metrics`` serves the text exposition format:

* ``marshall_x_decisions_total{verdict,tenant}`` — every signed decision;
* ``marshall_x_rule_hits_total{rule}`` — which rule decided (top-level rule
  name only, bounded to 500 label values so a crafted rule string cannot blow
  up the series count);
* ``marshall_x_evaluate_seconds`` — histogram of the evaluate call;
* ``marshall_x_execute_total{result}`` — capability-token executions;
* ``marshall_x_detector_hits_total{detector}``;
* ``marshall_x_vault_entries`` — gauge, updated on scrape.

Labels never carry an agent's arguments or ids, only verdicts, rule names and
tenant ids (validated by :mod:`marshall_x.tenancy`). Alert rules for these
series are in ``deploy/prometheus/marshall-x-alerts.yml``.

OpenTelemetry is optional: when ``opentelemetry`` is installed and
``MARSHALL_X_OTEL=1``, each evaluate also opens a span ``marshall_x.evaluate``
with the verdict and rule as attributes (export is configured the usual OTel
way, by the operator).
"""

from __future__ import annotations

import os
import re
import threading
from collections import defaultdict
from contextlib import contextmanager

BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)
_MAX_RULES = 500
_LABEL_OK = re.compile(r"[^A-Za-z0-9_.:+-]")


def _label(v: str) -> str:
    return _LABEL_OK.sub("_", str(v))[:80]


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with getattr(self, "_lock", threading.Lock()):
            self.decisions: dict[tuple[str, str], int] = defaultdict(int)
            self.rules: dict[str, int] = defaultdict(int)
            self.executes: dict[str, int] = defaultdict(int)
            self.detectors: dict[str, int] = defaultdict(int)
            self.hist = [0] * (len(BUCKETS) + 1)
            self.hist_sum = 0.0
            self.hist_count = 0

    def decision(self, verdict: str, tenant: str, rule: str) -> None:
        top = _label(rule.split("+")[0] if rule else "none")
        with self._lock:
            self.decisions[(_label(verdict), _label(tenant))] += 1
            if top in self.rules or len(self.rules) < _MAX_RULES:
                self.rules[top] += 1
            else:
                self.rules["_other"] += 1

    def observe_evaluate(self, seconds: float) -> None:
        with self._lock:
            self.hist_sum += seconds
            self.hist_count += 1
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    self.hist[i] += 1
                    return
            self.hist[-1] += 1

    def execute(self, result: str) -> None:
        with self._lock:
            self.executes[_label(result)] += 1

    def detector(self, name: str) -> None:
        with self._lock:
            self.detectors[_label(name)] += 1

    def render(self, vault_entries: int | None = None) -> str:
        with self._lock:
            out = ["# HELP marshall_x_decisions_total Signed decisions by verdict.",
                   "# TYPE marshall_x_decisions_total counter"]
            out += [f'marshall_x_decisions_total{{verdict="{v}",tenant="{t}"}} {n}'
                    for (v, t), n in sorted(self.decisions.items())]
            out += ["# HELP marshall_x_rule_hits_total Decisions by deciding rule.",
                    "# TYPE marshall_x_rule_hits_total counter"]
            out += [f'marshall_x_rule_hits_total{{rule="{r}"}} {n}' for r, n in sorted(self.rules.items())]
            out += ["# HELP marshall_x_execute_total Capability-token executions.",
                    "# TYPE marshall_x_execute_total counter"]
            out += [f'marshall_x_execute_total{{result="{r}"}} {n}' for r, n in sorted(self.executes.items())]
            out += ["# HELP marshall_x_detector_hits_total Detector findings.",
                    "# TYPE marshall_x_detector_hits_total counter"]
            out += [f'marshall_x_detector_hits_total{{detector="{d}"}} {n}' for d, n in sorted(self.detectors.items())]
            out += ["# HELP marshall_x_evaluate_seconds Time to decide one call.",
                    "# TYPE marshall_x_evaluate_seconds histogram"]
            cum = 0
            for b, n in zip(BUCKETS, self.hist):
                cum += n
                out.append(f'marshall_x_evaluate_seconds_bucket{{le="{b}"}} {cum}')
            out.append(f'marshall_x_evaluate_seconds_bucket{{le="+Inf"}} {self.hist_count}')
            out.append(f"marshall_x_evaluate_seconds_sum {self.hist_sum:.6f}")
            out.append(f"marshall_x_evaluate_seconds_count {self.hist_count}")
        if vault_entries is not None:
            out += ["# HELP marshall_x_vault_entries Records in the hash-chained vault.",
                    "# TYPE marshall_x_vault_entries gauge", f"marshall_x_vault_entries {vault_entries}"]
        return "\n".join(out) + "\n"


METRICS = Metrics()


@contextmanager
def span(name: str):
    """An OpenTelemetry span when enabled, else nothing."""
    if os.environ.get("MARSHALL_X_OTEL") != "1":
        yield None
        return
    try:
        from opentelemetry import trace
    except ImportError:
        yield None
        return
    with trace.get_tracer("marshall_x").start_as_current_span(name) as s:
        yield s
