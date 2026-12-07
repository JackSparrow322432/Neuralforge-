"""NeuralForge RAG — FastAPI Application Entrypoint."""

import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes import ingest, metrics, query, security
from src.models.database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database and models on startup."""
    await init_db()
    yield


app = FastAPI(
    title="NeuralForge RAG",
    description="Production-grade RAG pipeline with built-in evaluation",
    version="1.0.0",
    lifespan=lifespan,
)

# Explicit origins: "*" together with credentials lets any site call the API
# as the logged-in user (found by our own Security AI, CWE-942).
CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("NF_CORS_ORIGINS", "http://localhost:3000").split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_pipeline_metrics(request, call_next):
    """Track request latency for every endpoint."""
    start = time.perf_counter()
    response = await call_next(request)
    latency_ms = (time.perf_counter() - start) * 1000
    response.headers["X-Pipeline-Latency-Ms"] = f"{latency_ms:.2f}"
    return response


app.include_router(ingest.router, prefix="/api/v1", tags=["Ingestion"])
app.include_router(query.router, prefix="/api/v1", tags=["Query"])
app.include_router(metrics.router, prefix="/api/v1", tags=["Metrics"])
app.include_router(security.router, prefix="/api/v1", tags=["Security AI"])


@app.get("/health")
async def health_check():
    return {"status": "healthy", "version": "1.0.0"}
