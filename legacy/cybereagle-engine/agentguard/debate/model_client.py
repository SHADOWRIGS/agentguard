"""Thin wrapper around an OpenAI-compatible chat completions endpoint (Ollama, vLLM, etc.)."""

from __future__ import annotations

import httpx

from agentguard.config import settings


class ModelClient:
    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        temperature: float | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.base_url = (base_url or settings.model_base_url).rstrip("/")
        self.model = model or settings.model_name
        self.temperature = temperature if temperature is not None else settings.model_temperature
        self.timeout = timeout

    def call(
        self,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict | None = None,
    ) -> str:
        """Send a chat completion request and return the assistant content."""
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        body: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
        }
        if json_schema is not None:
            body["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/chat/completions"
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()

        data = resp.json()
        return data["choices"][0]["message"]["content"]
