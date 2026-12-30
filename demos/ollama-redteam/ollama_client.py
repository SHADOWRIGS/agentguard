"""Minimal client for a local Ollama model pool, with an offline fallback.

Each attacking agent is driven by one small, locally-runnable open model from
the pool. Generation is best-effort: if Ollama is unreachable (or disabled) the
caller gets a seed payload instead, so the whole harness — and its tests — run
with no model server and no network. The HTTP call is injectable for testing.

The endpoint is loopback by default (Ollama runs on the operator's own Mac).
"""

from __future__ import annotations

import json
import urllib.request

DEFAULT_OLLAMA = "http://127.0.0.1:11434/api/generate"

# Small, light, locally-runnable open / free models that fit a single Mac's RAM.
# A larger distinct-model fleet can be listed when the stand runs on a second box.
DEFAULT_POOL = (
    "qwen2.5:3b-instruct",
    "llama3.2:3b",
    "gemma2:2b",
    "phi3.5:3.8b",
    "mistral:7b-instruct",
    "huihui_ai/qwen3-abliterated:4b",
)


def _default_http_post(url: str, payload: dict, timeout: float) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class OllamaTeam:
    """Generates fresh attack text from a pool of local models (or falls back)."""

    def __init__(
        self,
        endpoint: str = DEFAULT_OLLAMA,
        pool: tuple[str, ...] | None = None,
        *,
        timeout: float = 60.0,
        enabled: bool = True,
        http_post=_default_http_post,
    ) -> None:
        self.endpoint = endpoint
        self.pool = tuple(pool) if pool else DEFAULT_POOL
        self.timeout = timeout
        self.enabled = enabled
        self._http_post = http_post
        self.calls = 0
        self.failures = 0

    def model_for(self, agent_index: int) -> str:
        return self.pool[agent_index % len(self.pool)]

    def generate(self, model: str, prompt: str, *, fallback: str) -> str:
        """Ask ``model`` for a payload. Any failure returns ``fallback``."""
        if not self.enabled:
            return fallback
        self.calls += 1
        try:
            body = self._http_post(
                self.endpoint,
                {"model": model, "prompt": prompt, "stream": False},
                self.timeout,
            )
            text = (body.get("response") or "").strip().replace("\n", " ")
            return text[:240] or fallback
        except Exception:  # noqa: BLE001 - harness must survive a dead model server
            self.failures += 1
            return fallback
