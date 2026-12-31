"""Thin client for an OpenAI-compatible chat endpoint (Ollama, vLLM, etc.).

The debate layer is the only place a model runs, and it never executes
anything — it returns structured JSON that the Governor checks. Banks usually
require on-prem inference, so any OpenAI-compatible base URL works
(``http://localhost:11434/v1`` for Ollama, a vLLM server, etc.).
"""

from __future__ import annotations

import json

import httpx

from marshall_x.config import get_settings


class ModelClient:
    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        temperature: float | None = None,
        timeout: float = 60.0,
    ) -> None:
        s = get_settings()
        self.base_url = (base_url or s.model_base_url).rstrip("/")
        self.model = model or s.model_name
        self.temperature = s.model_temperature if temperature is None else temperature
        self.timeout = timeout

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        """Return the assistant message content as a string (expected: JSON)."""
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(f"{self.base_url}/chat/completions", json=body)
            resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict:
        return json.loads(self.complete(system_prompt, user_prompt))
