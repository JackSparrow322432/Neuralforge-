"""OpenAI/DeepSeek-compatible /v1 API: auth, formats, reasoning, aliases."""

import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from src.security import chat  # noqa: E402
from src.security.openai_api import resolve_model  # noqa: E402
from src.security.webapp import create_app  # noqa: E402

KEY = "nf-test-key"
AUTH = {"Authorization": f"Bearer {KEY}"}


@pytest.fixture()
def client(monkeypatch):
    seen = {}

    async def fake_stream(messages, model=None, think=False):
        seen.update(messages=messages, model=model, think=think)
        if think:
            yield ("thinking", "Сначала подумаю. ")
        yield "Привет"
        yield "!"

    monkeypatch.setattr(chat, "stream_reply", fake_stream)
    c = TestClient(create_app("ui-token", api_key=KEY), base_url="http://127.0.0.1:8765")
    c.seen = seen
    return c


def test_requires_api_key(client):
    assert client.get("/v1/models").status_code == 401
    r = client.get("/v1/models", headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_api_key"
    # the browser UI token must not open the API
    assert client.get("/v1/models", headers={"X-NF-Token": "ui-token"}).status_code == 401


def test_foreign_host_rejected():
    c = TestClient(create_app("t", api_key=KEY), base_url="http://evil.example:8765")
    assert c.get("/v1/models", headers=AUTH).status_code == 403


def test_models_list(client):
    ids = [m["id"] for m in client.get("/v1/models", headers=AUTH).json()["data"]]
    assert {"nf-chat", "nf-reasoner", "nf-chat-web"} <= set(ids)


def test_completion_non_stream_with_reasoning(client):
    body = {
        "model": "deepseek-reasoner",
        "messages": [
            {"role": "system", "content": "Отвечай кратко."},
            {"role": "user", "content": [{"type": "text", "text": "Привет"}]},
        ],
    }
    r = client.post("/v1/chat/completions", json=body, headers=AUTH)
    assert r.status_code == 200
    msg = r.json()["choices"][0]["message"]
    assert msg["content"] == "Привет!"
    assert msg["reasoning_content"] == "Сначала подумаю. "
    assert client.seen["think"] is True
    sys_msgs = [m["content"] for m in client.seen["messages"] if m["role"] == "system"]
    assert "NeuralForge Assistant" in sys_msgs[0]  # general persona first
    assert any("Отвечай кратко." in m for m in sys_msgs[1:])  # app's system prompt kept after it


def test_completion_stream_sse(client):
    body = {"model": "nf-reasoner", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
    r = client.post("/v1/chat/completions", json=body, headers=AUTH)
    lines = [l[6:] for l in r.text.splitlines() if l.startswith("data: ")]
    assert lines[-1] == "[DONE]"
    chunks = [json.loads(l) for l in lines[:-1]]
    deltas = [c["choices"][0]["delta"] for c in chunks]
    assert "".join(d.get("content", "") for d in deltas) == "Привет!"
    assert "".join(d.get("reasoning_content", "") for d in deltas) == "Сначала подумаю. "
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"


def test_raw_ollama_model_name_passed_through(client):
    body = {"model": "qwen3.8:27b", "messages": [{"role": "user", "content": "hi"}]}
    client.post("/v1/chat/completions", json=body, headers=AUTH)
    assert client.seen["model"] == "qwen3.8:27b" and client.seen["think"] is False


def test_last_message_must_be_user(client):
    body = {"messages": [{"role": "assistant", "content": "x"}]}
    assert client.post("/v1/chat/completions", json=body, headers=AUTH).status_code == 400


def test_works_with_official_openai_sdk(monkeypatch):
    """A real server on a free port, driven by the official `openai` package."""
    openai = pytest.importorskip("openai")
    import socket
    import threading
    import time as _t

    import uvicorn

    async def fake_stream(messages, model=None, think=False):
        if think:
            yield ("thinking", "Думаю. ")
        yield "Привет!"

    monkeypatch.setattr(chat, "stream_reply", fake_stream)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(create_app("t", api_key=KEY), host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            _t.sleep(0.05)
        sdk = openai.OpenAI(base_url=f"http://127.0.0.1:{port}/v1", api_key=KEY)
        r = sdk.chat.completions.create(model="nf-chat", messages=[{"role": "user", "content": "hi"}])
        assert r.choices[0].message.content == "Привет!"
        stream = sdk.chat.completions.create(
            model="nf-reasoner", stream=True, messages=[{"role": "user", "content": "hi"}]
        )
        text = "".join((c.choices[0].delta.content or "") for c in stream if c.choices)
        assert text == "Привет!"
        assert [m.id for m in sdk.models.list()][0] == "nf-chat"
        with pytest.raises(openai.AuthenticationError):
            openai.OpenAI(base_url=f"http://127.0.0.1:{port}/v1", api_key="nf-wrong").models.list()
    finally:
        server.should_exit = True
        thread.join(timeout=5)


@pytest.mark.parametrize(
    "name,expect",
    [
        ("nf-chat", (None, "general", False, False)),
        ("deepseek-reasoner", (None, "general", True, False)),
        ("nf-security-reasoner-web", (None, "security", True, True)),
        ("deepseek-r1:14b", ("deepseek-r1:14b", "general", False, False)),
    ],
)
def test_resolve_model(name, expect):
    r = resolve_model(name)
    assert (r["llm"], r["persona"], r["think"], r["web"]) == expect


def test_think_splitter_handles_split_tags():
    s = chat.ThinkSplitter()
    out = []
    for piece in ["<thi", "nk>reason", "ing</th", "ink>Ans", "wer"]:
        out += s.feed(piece)
    out += s.flush()
    thinking = "".join(t for k, t in out if k == "thinking")
    text = "".join(t for k, t in out if k == "text")
    assert thinking == "reasoning" and text == "Answer"
