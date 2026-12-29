"""Minimal LLM clients for triage.

- ``OllamaClient``: local models (default; nothing leaves the machine).
- ``OpenAICompatibleClient``: any server speaking the OpenAI chat API —
  vLLM, LM Studio, llama.cpp server, and hosted providers that expose an
  OpenAI-compatible endpoint (for example Yandex Cloud AI Studio).

Both ask for JSON output. Configure with env vars:
NF_LLM_PROVIDER=ollama|openai, NF_LLM_MODEL, NF_LLM_BASE_URL, NF_LLM_API_KEY,
NF_LLM_TIMEOUT (seconds, default 180), NF_LLM_NUM_CTX (Ollama context, default 8192),
NF_LLM_THINK=1 to let reasoning models (Qwen3, DeepSeek-R1) think before answering.
"""

from __future__ import annotations

import os
from typing import Protocol

import httpx


class LLMClient(Protocol):
    model: str

    async def complete(self, system: str, prompt: str) -> str: ...


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


class OllamaClient:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
    ):
        self.model: str = (
            model or os.getenv("NF_LLM_MODEL") or os.getenv("OLLAMA_MODEL") or "llama3:8b"
        )
        self.base_url = (
            base_url
            or os.getenv("NF_LLM_BASE_URL")
            or os.getenv("OLLAMA_URL")
            or "http://localhost:11434"
        ).rstrip("/")
        self.timeout = timeout or _env_float("NF_LLM_TIMEOUT", 180)
        self.num_ctx = int(_env_float("NF_LLM_NUM_CTX", 8192))
        self.think = os.getenv("NF_LLM_THINK", "0") == "1"

    async def complete(self, system: str, prompt: str) -> str:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "system": system,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                    # Reasoning models otherwise spend the token budget thinking
                    # and return an empty answer. Ignored by older Ollama.
                    "think": self.think,
                    "options": {
                        "temperature": 0.0,
                        "num_predict": 900,
                        "num_ctx": self.num_ctx,
                    },
                },
            )
            r.raise_for_status()
            return r.json()["response"]


class OpenAICompatibleClient:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
    ):
        self.model: str = model or os.getenv("NF_LLM_MODEL") or "gpt-4o-mini"
        self.base_url = (
            base_url or os.getenv("NF_LLM_BASE_URL") or "http://localhost:8001/v1"
        ).rstrip("/")
        self.api_key = api_key or os.getenv("NF_LLM_API_KEY", "")
        self.timeout = timeout or _env_float("NF_LLM_TIMEOUT", 180)

    async def complete(self, system: str, prompt: str) -> str:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self.model,
                    "temperature": 0.0,
                    "max_tokens": 900,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]


def client_from_env() -> LLMClient:
    provider = os.getenv("NF_LLM_PROVIDER", "ollama").lower()
    if provider in {"openai", "openai-compatible", "vllm", "yandex"}:
        return OpenAICompatibleClient()
    return OllamaClient()
