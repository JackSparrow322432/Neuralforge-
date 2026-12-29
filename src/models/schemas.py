"""Pydantic request/response schemas for the API."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from src.models.database import DEFAULT_COLLECTION


class IngestResponse(BaseModel):
    document_id: int
    filename: str
    total_chunks: int
    chunking_strategy: str
    processing_time_ms: float
    collection: str = DEFAULT_COLLECTION


class IngestURLRequest(BaseModel):
    url: str
    chunking_strategy: str = "recursive"
    chunk_size: int = Field(default=512, ge=64, le=4096)
    chunk_overlap: int = Field(default=50, ge=0, le=1024)
    collection: str = DEFAULT_COLLECTION


class QueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    retrieval_mode: Literal["hybrid", "dense", "sparse"] = "hybrid"
    top_k: int = Field(default=5, ge=1, le=50)
    eval: bool = True
    collection: str | None = None


class SourceChunk(BaseModel):
    chunk_id: int
    content: str
    score: float
    document_name: str
    rerank_score: float | None = None


class EvaluationResult(BaseModel):
    faithfulness: float
    relevance: float
    answer_correctness: float
    hallucination_score: float


class PipelineMetrics(BaseModel):
    retrieval_latency_ms: float
    rerank_latency_ms: float
    generation_latency_ms: float
    evaluation_latency_ms: float
    total_latency_ms: float
    total_tokens: int
    prompt_tokens: int
    completion_tokens: int
    chunks_retrieved: int
    chunks_after_rerank: int


class QueryResponse(BaseModel):
    answer: str
    sources: list[SourceChunk]
    evaluation: EvaluationResult | None = None
    pipeline_metrics: PipelineMetrics


class MetricsSummary(BaseModel):
    total_queries: int
    avg_faithfulness: float
    avg_relevance: float
    avg_correctness: float
    avg_hallucination: float
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float


class TimeSeriesPoint(BaseModel):
    timestamp: datetime
    value: float


class MetricsTrend(BaseModel):
    metric_name: str
    data_points: list[TimeSeriesPoint]
