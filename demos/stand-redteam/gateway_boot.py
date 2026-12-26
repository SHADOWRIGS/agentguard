# ruff: noqa: I001 — inject the trusted collector BEFORE importing the app.
"""Launch the Marshalix gateway with the red-team trusted collector wired in.

Run:  uvicorn gateway_boot:app  (MARSHALIX_POLICIES_DIR must point at ./policies)
No Marshalix source is modified — only the evidence-collector singleton is set.
"""

from __future__ import annotations

from collector import StandEvidenceCollector
from marshalix.gateway import deps

deps._evidence = StandEvidenceCollector()

from marshalix.gateway.app import app

__all__ = ["app"]
