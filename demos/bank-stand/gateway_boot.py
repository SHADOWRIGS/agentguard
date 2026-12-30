# ruff: noqa: I001 — this bootstrap deliberately injects a collector
# BEFORE importing the app, and re-exports `app` for `uvicorn gateway_boot:app`.
"""Launch the Marshall X gateway with the trusted bank collector wired in.

Run with:  uvicorn gateway_boot:app  (from this directory)

We only *inject* a trusted collector; no Marshall X source is modified. The
evidence collector singleton is created lazily per request via
deps.get_evidence(), so setting deps._evidence before the first request is
honoured.
"""

from __future__ import annotations

from bank_collector import BankEvidenceCollector
from marshall_x.gateway import deps

deps._evidence = BankEvidenceCollector()

from marshall_x.gateway.app import app

__all__ = ["app"]
