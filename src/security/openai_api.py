"""OpenAI/DeepSeek-compatible API for the local assistant.

    base_url = http://127.0.0.1:8765/v1      api_key = see `python -m src.security api-key`

Models (DeepSeek-style names):
    nf-chat / deepseek-chat            general assistant
    nf-reasoner / deepseek-reasoner    general assistant that reasons first
    nf-security, nf-security-reasoner  security assistant (CWE knowledge base)
    <any of the above>-web             + internet access with the five-stage checks
    <an Ollama model name>             that model directly, general assistant
Extra body fields (OpenAI SDK: extra_body=...): web, think, persona ("general"|"security").

Reasoning is returned in ``reasoning_content`` exactly like the DeepSeek API, so
clients written for DeepSeek show it without changes. Web sources and the
results of the five checks are added as ``nf_sources`` / ``nf_checks``.
"""

from __future__ import annotations

import json
import os
import secrets
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

ALIASES = {
    "nf-chat": ("general", False),
    "nf-assistant": ("general", False),
    "deepseek-chat": ("general", False),
    "nf-reasoner": ("general", True),
    "deepseek-reasoner": ("general", True),
    "nf-security": ("security", False),
    "security-ai": ("security", False),
    "nf-security-reasoner": ("security", True),
}
PUBLIC_MODELS = ["nf-chat", "nf-reasoner", "nf-security", "nf-security-reasoner"]


def key_file() -> Path:
    return Path(os.getenv("NF_HOME", Path.home() / ".neuralforge")) / "api_key"


def load_or_create_api_key() -> str:
    """NF_API_KEY, or a key stored in ~/.neuralforge/api_key (created on first run)."""
    env = os.getenv("NF_API_KEY")
    if env:
        return env
    path = key_file()
    if path.is_file():
        key = path.read_text(encoding="utf-8").strip()
        if key:
            return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = "nf-" + secrets.token_urlsafe(32)
    path.write_text(key, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def resolve_model(name: str) -> dict:
    """Map a requested model name to (llm model, persona, think, web)."""
    raw = (name or "nf-chat").strip()
    low = raw.lower()
    web = False
    if low.endswith("-web"):
        web, low, raw = True, low[:-4], raw[:-4]
    if low in ALIASES:
        persona, think = ALIASES[low]
        return {"llm": None, "persona": persona, "think": think, "web": web}
    return {"llm": raw, "persona": "general", "think": False, "web": web}


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # [{"type": "text", "text": ...}, {"type": "image_url"...}]
        return "\n".join(
            p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
        )
    return ""


def _error(status: int, message: str, code: str = "invalid_request_error") -> JSONResponse:
    return JSONResponse(
        {"error": {"message": message, "type": code, "code": code}}, status_code=status
    )


def check_api_key(request: Request, api_key: str) -> JSONResponse | None:
    auth = request.headers.get("authorization", "")
    given = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not given or not secrets.compare_digest(given, api_key):
        return _error(
            401, "Invalid or missing API key (Authorization: Bearer nf-...)", "invalid_api_key"
        )
    return None


def register(app: FastAPI, api_key: str, get_kb) -> None:
    @app.get("/v1/models")
    def models():
        now = int(time.time())
        data = [
            {"id": m, "object": "model", "created": now, "owned_by": "neuralforge"}
            for m in PUBLIC_MODELS
        ]
        data += [
            {"id": m + "-web", "object": "model", "created": now, "owned_by": "neuralforge"}
            for m in PUBLIC_MODELS
        ]
        return {"object": "list", "data": data}

    @app.post("/v1/chat/completions")
    async def completions(request: Request):
        from src.security.chat import answer_events, knowledge_for

        try:
            body = await request.json()
        except ValueError:
            return _error(400, "Body must be JSON")
        msgs = body.get("messages")
        if not isinstance(msgs, list) or not msgs:
            return _error(400, "`messages` must be a non-empty list")
        if len(msgs) > 200:
            return _error(400, "Too many messages")

        cfg = resolve_model(str(body.get("model", "nf-chat")))
        think = bool(body.get("think", cfg["think"]))
        web = bool(body.get("web", cfg["web"]))
        persona = body.get("persona", cfg["persona"])
        if persona not in {"general", "security"}:
            persona = "general"

        system_parts, history = [], []
        for m in msgs:
            if not isinstance(m, dict):
                continue
            role, content = m.get("role"), _text(m.get("content"))
            if role in {"system", "developer"}:
                system_parts.append(content)
            elif role in {"user", "assistant"} and content:
                history.append({"role": role, "content": content})
        if not history or history[-1]["role"] != "user":
            return _error(400, "The last message must be from the user")

        entries = knowledge_for(history[-1]["content"], get_kb()) if persona == "security" else []
        events = answer_events(
            history,
            entries,
            None,
            cfg["llm"],
            web,
            think=think,
            persona=persona,
            extra_system="\n\n".join(system_parts),
        )
        cid = "chatcmpl-" + uuid.uuid4().hex[:24]
        created = int(time.time())
        model_name = str(body.get("model", "nf-chat"))

        def sources_footer(sources: list[dict]) -> str:
            if not sources:
                return ""
            lines = [f"[{s['n']}] {s['title'] or s['domain']} — {s['url']}" for s in sources]
            return "\n\n---\nИсточники:\n" + "\n".join(lines)

        if not body.get("stream"):
            content, reasoning, checks, sources = "", "", [], []
            async for ev in events:
                t = ev["type"]
                if t == "text":
                    content += ev["text"]
                elif t == "thinking":
                    reasoning += ev["text"]
                elif t == "stage":
                    checks.append(ev)
                elif t == "sources":
                    sources = ev["items"]
            message = {"role": "assistant", "content": content + sources_footer(sources)}
            if reasoning:
                message["reasoning_content"] = reasoning
            return {
                "id": cid,
                "object": "chat.completion",
                "created": created,
                "model": model_name,
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                "nf_checks": checks,
                "nf_sources": sources,
            }

        def chunk(delta: dict, finish=None, extra: dict | None = None) -> str:
            obj = {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model_name,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            if extra:
                obj.update(extra)
            return "data: " + json.dumps(obj, ensure_ascii=False) + "\n\n"

        async def sse():
            yield chunk({"role": "assistant", "content": ""})
            checks, sources = [], []
            async for ev in events:
                t = ev["type"]
                if t == "text":
                    yield chunk({"content": ev["text"]})
                elif t == "thinking":
                    yield chunk({"reasoning_content": ev["text"]})
                elif t == "stage":
                    checks.append(ev)
                elif t == "sources":
                    sources = ev["items"]
            footer = sources_footer(sources)
            if footer:
                yield chunk({"content": footer})
            yield chunk({}, "stop", {"nf_checks": checks, "nf_sources": sources})
            yield "data: [DONE]\n\n"

        return StreamingResponse(
            sse(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
