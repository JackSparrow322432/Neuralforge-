"""Local web app for the Security AI auditor.

    python -m src.security serve            # http://127.0.0.1:8765

No database, no PyTorch: the same offline scanners as the CLI, plus optional
LLM triage through Ollama or any OpenAI-compatible endpoint.

The server is meant for one person on their own machine, so it is hardened
against the two ways a *web page* could abuse a localhost service:
- it binds to 127.0.0.1 and rejects any Host header that is not localhost
  (DNS-rebinding);
- every API call must carry a per-launch token in a custom header, which a
  cross-site form or fetch cannot send without a CORS preflight that we never
  approve (CSRF).
Scanned code is attacker-controlled; the page renders it with textContent only.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from src.security.archive import UnsafeArchiveError, safe_extract_zip
from src.security.findings import Severity
from src.security.report import summary, to_json, to_markdown, to_sarif
from src.security.scanner import ScanResult, scan_path

INDEX_HTML = Path(__file__).parent / "web" / "index.html"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
MAX_JOBS = 20


class ChatMessage(BaseModel):
    role: str
    content: str = Field(max_length=20_000)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=60)
    model: str = ""
    job_id: str = ""  # include this scan's findings as context
    web: bool = False  # allow internet access (five-stage checked)
    think: bool = False  # let the model reason before answering
    persona: str = "security"  # "security" | "general"


@dataclass
class Job:
    id: str
    target: str
    stage: str = "queued"  # queued | scanning | triage | done | error
    done: int = 0
    total: int = 0
    error: str = ""
    started: float = field(default_factory=time.time)
    finished: float | None = None
    result: ScanResult | None = None
    cancel: threading.Event = field(default_factory=threading.Event)

    def public(self, with_result: bool = False) -> dict:
        data = {
            "id": self.id,
            "target": self.target,
            "stage": self.stage,
            "done": self.done,
            "total": self.total,
            "error": self.error,
            "elapsed": round((self.finished or time.time()) - self.started, 1),
        }
        if with_result and self.result is not None:
            data["report"] = json.loads(to_json(self.result))
        return data


def create_app(token: str | None = None, api_key: str | None = None) -> FastAPI:
    from src.security import openai_api

    token = token or secrets.token_urlsafe(24)
    api_key = api_key or openai_api.load_or_create_api_key()
    app = FastAPI(title="NeuralForge Security AI", docs_url=None, redoc_url=None)
    app.state.token = token
    app.state.api_key = api_key
    jobs: dict[str, Job] = {}
    lock = threading.Lock()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host not in ALLOWED_HOSTS:
            return JSONResponse({"detail": "Host not allowed"}, status_code=403)
        if request.url.path.startswith("/api/"):
            if not secrets.compare_digest(request.headers.get("x-nf-token", ""), token):
                return JSONResponse({"detail": "Bad or missing token"}, status_code=403)
        if request.url.path.startswith("/v1/") and request.method != "OPTIONS":
            denied = openai_api.check_api_key(request, api_key)
            if denied:
                return denied
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return INDEX_HTML.read_text(encoding="utf-8").replace("__NF_TOKEN__", token)

    @app.get("/api/status")
    async def status() -> dict:
        provider = os.getenv("NF_LLM_PROVIDER", "ollama").lower()
        info: dict = {
            "provider": provider,
            "default_model": os.getenv("NF_LLM_MODEL")
            or os.getenv("OLLAMA_MODEL", "llama3:8b"),
            "models": [],
            "llm_reachable": False,
            "bandit": shutil.which("bandit") is not None,
            "semgrep": shutil.which("semgrep") is not None,
            "cwd": str(Path.cwd()),
        }
        if provider == "ollama":
            base = (
                os.getenv("NF_LLM_BASE_URL")
                or os.getenv("OLLAMA_URL")
                or "http://localhost:11434"
            ).rstrip("/")
            try:
                async with httpx.AsyncClient(timeout=2) as client:
                    r = await client.get(f"{base}/api/tags")
                    r.raise_for_status()
                    info["models"] = sorted(m["name"] for m in r.json().get("models", []))
                    info["llm_reachable"] = True
            except Exception as e:  # noqa: BLE001
                info["llm_error"] = f"Ollama не отвечает ({base}) — запустите Ollama"
        else:
            info["llm_reachable"] = bool(os.getenv("NF_LLM_BASE_URL"))
        return info

    def _register(job: Job) -> None:
        with lock:
            if len(jobs) >= MAX_JOBS:  # forget the oldest finished jobs
                for old in sorted(jobs.values(), key=lambda j: j.started):
                    if old.stage in {"done", "error"}:
                        jobs.pop(old.id, None)
                        break
            jobs[job.id] = job

    def _start(job: Job, root: Path, opts: dict, cleanup: Path | None) -> None:
        threading.Thread(
            target=_run_job, args=(job, root, opts, cleanup), daemon=True
        ).start()

    @app.post("/api/scan")
    async def start_scan(
        path: str = Form(default=""),
        file: UploadFile | None = File(default=None),
        triage: bool = Form(default=False),
        model: str = Form(default=""),
        lang: str = Form(default="ru"),
        max_triage: int = Form(default=30, ge=1, le=500),
        bandit: bool = Form(default=False),
        min_severity: str = Form(default="low"),
    ) -> dict:
        if min_severity not in {s.value for s in Severity}:
            raise HTTPException(400, "Unknown severity")
        opts = {
            "triage": triage,
            "model": model.strip(),
            "lang": lang,
            "max_triage": max_triage,
            "bandit": bandit,
            "min_severity": min_severity,
        }
        cleanup: Path | None = None
        if file is not None and file.filename:
            if not file.filename.lower().endswith(".zip"):
                raise HTTPException(400, "Загрузите .zip архив")
            data = await file.read(MAX_UPLOAD_BYTES + 1)
            if len(data) > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "Архив больше 50 МБ")
            cleanup = Path(tempfile.mkdtemp(prefix="nf-sec-ui-"))
            archive = cleanup / "upload.zip"
            archive.write_bytes(data)
            root = cleanup / "src"
            try:
                safe_extract_zip(archive, root)
            except (UnsafeArchiveError, zipfile.BadZipFile) as e:
                shutil.rmtree(cleanup, ignore_errors=True)
                raise HTTPException(400, f"Архив отклонён: {e}") from e
            target = file.filename
        else:
            raw = path.strip().strip('"')
            if not raw:
                raise HTTPException(400, "Укажите путь к папке или загрузите ZIP")
            root = Path(raw).expanduser()
            if not root.exists():
                raise HTTPException(400, f"Путь не найден: {root}")
            target = str(root.resolve())

        job = Job(id=uuid.uuid4().hex[:12], target=target)
        _register(job)
        _start(job, root, opts, cleanup)
        return job.public()

    @app.get("/api/jobs/{job_id}")
    def job_status(job_id: str) -> dict:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Задача не найдена")
        return job.public(with_result=job.stage == "done")

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel(job_id: str) -> dict:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Задача не найдена")
        job.cancel.set()
        return job.public()

    kb_holder: dict = {}

    def get_kb():
        from src.security.knowledge import LocalKnowledge

        return kb_holder.setdefault("kb", LocalKnowledge())

    openai_api.register(app, api_key, get_kb)

    cors = [o.strip() for o in os.getenv("NF_API_CORS_ORIGINS", "").split(",") if o.strip()]
    if cors:  # browser apps on this computer, e.g. http://localhost:3000
        from fastapi.middleware.cors import CORSMiddleware

        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],  # never X-NF-Token
        )

    @app.get("/api/apikey")
    def apikey(request: Request) -> dict:
        port = request.url.port or 8765
        return {"base_url": f"http://127.0.0.1:{port}/v1", "api_key": api_key, "models": openai_api.PUBLIC_MODELS}

    @app.post("/api/chat")
    async def chat(req: ChatRequest):
        from src.security.chat import answer_events, knowledge_for
        from src.security.knowledge import LocalKnowledge

        kb = get_kb()
        history = [m.model_dump() for m in req.messages]
        question = next(
            (m["content"] for m in reversed(history) if m["role"] == "user"), ""
        )
        persona = req.persona if req.persona in {"security", "general"} else "security"
        entries = knowledge_for(question, kb) if persona == "security" else []
        scan = None
        if req.job_id:
            job = jobs.get(req.job_id)
            if job and job.result is not None and job.stage == "done":
                scan = job.result
        async def gen():
            yield json.dumps(
                {"type": "kb", "items": [{"id": e.id, "title": e.title} for e in entries]},
                ensure_ascii=False,
            ) + "\n"
            async for event in answer_events(
                history, entries, scan, req.model.strip() or None, req.web,
                think=req.think, persona=persona,
            ):
                yield json.dumps(event, ensure_ascii=False) + "\n"

        return StreamingResponse(
            gen(),
            media_type="application/x-ndjson; charset=utf-8",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/jobs/{job_id}/report.{fmt}")
    def download(job_id: str, fmt: str):
        job = jobs.get(job_id)
        if not job or job.result is None:
            raise HTTPException(404, "Отчёт ещё не готов")
        render = {
            "md": (to_markdown, "text/markdown"),
            "json": (to_json, "application/json"),
            "sarif": (to_sarif, "application/sarif+json"),
        }.get(fmt)
        if not render:
            raise HTTPException(404, "Неизвестный формат")
        fn, media = render
        return HTMLResponse(
            fn(job.result),
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="security-report.{fmt}"'
            },
        )

    return app


def _run_job(job: Job, root: Path, opts: dict, cleanup: Path | None) -> None:
    try:
        job.stage = "scanning"
        result = scan_path(root, use_bandit=opts["bandit"])
        result.root = job.target  # never show temp paths
        floor = Severity(opts["min_severity"]).rank
        result.findings = [f for f in result.findings if f.severity.rank >= floor]
        job.result = result
        if opts["triage"] and result.findings and not job.cancel.is_set():
            job.stage = "triage"
            asyncio.run(_triage(job, root, opts))
        job.stage = "done"
    except Exception as e:  # noqa: BLE001 — surface any failure to the page
        job.stage = "error"
        job.error = f"{type(e).__name__}: {e}"
    finally:
        job.finished = time.time()
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


async def _triage(job: Job, root: Path, opts: dict) -> None:
    from src.security.knowledge import LocalKnowledge
    from src.security.llm import OllamaClient, client_from_env
    from src.security.triage import TriageConfig, triage_finding

    llm = client_from_env()
    if opts["model"]:
        if isinstance(llm, OllamaClient):
            llm = OllamaClient(model=opts["model"])
        else:
            llm.model = opts["model"]
    config = TriageConfig(language=opts["lang"], max_findings=opts["max_triage"])
    knowledge = LocalKnowledge()
    assert job.result is not None
    queue = sorted(job.result.findings, key=lambda f: -f.severity.rank)
    queue = queue[: config.max_findings]
    job.total = len(queue)
    sem = asyncio.Semaphore(config.concurrency)

    async def run(f) -> None:
        async with sem:
            if job.cancel.is_set():
                return
            f.triage = await triage_finding(f, root, llm, knowledge, config)
            job.done += 1

    await asyncio.gather(*(run(f) for f in queue))
    s = summary(job.result.findings)
    if job.cancel.is_set():
        job.result.errors.append(
            f"Triage cancelled after {job.done}/{job.total} findings."
        )
    elif s["triaged"] and all(
        f.triage.explanation.startswith("Triage failed") for f in queue if f.triage
    ):
        job.result.errors.append(
            "Every LLM call failed — check that Ollama is running and the model is pulled."
        )


def serve(
    host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True, model: str | None = None
) -> None:
    import webbrowser

    import uvicorn

    from src.security.openai_api import key_file

    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("The web app only listens on localhost.")
    if model:
        os.environ["NF_LLM_MODEL"] = model
    app = create_app()
    url = f"http://127.0.0.1:{port}/"
    print(f"NeuralForge AI: {url}  (Ctrl+C to stop)")
    print(f"API (OpenAI/DeepSeek-compatible): {url}v1   key: {key_file()}")
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")
