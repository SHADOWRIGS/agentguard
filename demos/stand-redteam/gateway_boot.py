# ruff: noqa: I001 — inject the trusted collector BEFORE importing the app.
"""Launch the Marshall X gateway with the red-team trusted collector wired in.

Run:  uvicorn gateway_boot:app  (MARSHALL_X_POLICIES_DIR must point at ./policies)
No Marshall X source is modified — only the evidence-collector singleton is set.
"""

from __future__ import annotations

from collector import StandEvidenceCollector
from marshall_x.gateway import deps

deps._evidence = StandEvidenceCollector()

from marshall_x.gateway.app import app

__all__ = ["app"]
