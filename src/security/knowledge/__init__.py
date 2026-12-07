"""Security knowledge retrieval for triage.

Two backends behind one interface:

- ``LocalKnowledge`` — the curated CWE markdown in this folder, searched with an
  exact CWE-id lookup plus BM25. No database, no GPU: the CLI and CI use it.
- ``NeuralForgeKnowledge`` — the full NeuralForge pipeline (pgvector dense +
  BM25 + RRF + cross-encoder) over the ``security-kb`` collection, for when
  the knowledge base grows beyond a hand-written file (full MITRE CWE, CVE
  advisories, internal policies).

Retrieval order mirrors how a human reviewer works: first read the entry for
the exact CWE the scanner reported, then related entries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from src.security.findings import Finding

KB_PATH = Path(__file__).with_name("cwe_kb.md")
KB_COLLECTION = "security-kb"
_TOKEN = re.compile(r"[a-z0-9_$]+")


@dataclass(frozen=True)
class KBEntry:
    id: str  # "CWE-89"
    title: str
    text: str
    score: float = 0.0


class Knowledge(Protocol):
    async def lookup(self, finding: Finding, top_k: int = 3) -> list[KBEntry]: ...


def parse_kb(markdown: str) -> list[KBEntry]:
    entries = []
    for block in re.split(r"\n(?=## )", markdown):
        m = re.match(r"## (CWE-\d+):\s*(.+)", block)
        if m:
            entries.append(
                KBEntry(id=m.group(1), title=m.group(2).strip(), text=block.strip())
            )
    return entries


def finding_query(finding: Finding) -> str:
    return f"{finding.cwe} {finding.title} {finding.message} {finding.owasp}"


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


class LocalKnowledge:
    def __init__(self, path: Path = KB_PATH):
        self.entries = parse_kb(path.read_text(encoding="utf-8"))
        self.by_id = {e.id: e for e in self.entries}
        self._bm25 = None
        try:
            from rank_bm25 import BM25Okapi

            self._bm25 = BM25Okapi([_tokens(e.text) for e in self.entries])
        except ImportError:  # fall back to plain token overlap
            self._sets = [set(_tokens(e.text)) for e in self.entries]

    def search(self, query: str, top_k: int = 3) -> list[KBEntry]:
        q = _tokens(query)
        if self._bm25 is not None:
            scores = list(self._bm25.get_scores(q))
        else:
            qs = set(q)
            scores = [len(qs & s) / (len(qs) or 1) for s in self._sets]
        ranked = sorted(zip(self.entries, scores), key=lambda x: -x[1])
        return [
            KBEntry(e.id, e.title, e.text, float(s)) for e, s in ranked[:top_k] if s > 0
        ]

    async def lookup(self, finding: Finding, top_k: int = 3) -> list[KBEntry]:
        results: list[KBEntry] = []
        exact = self.by_id.get(finding.cwe)
        if exact:
            results.append(KBEntry(exact.id, exact.title, exact.text, score=1e9))
        for e in self.search(finding_query(finding), top_k + 1):
            if all(e.id != r.id for r in results):
                results.append(e)
        return results[:top_k]


class NeuralForgeKnowledge:
    """Hybrid retrieval over the ``security-kb`` collection in Postgres."""

    def __init__(self, session, rerank_results: bool = True):
        self.session = session
        self.rerank_results = rerank_results

    async def lookup(self, finding: Finding, top_k: int = 3) -> list[KBEntry]:
        from src.retrieval.dense import dense_search
        from src.retrieval.fusion import reciprocal_rank_fusion
        from src.retrieval.sparse import sparse_search

        query = finding_query(finding)
        dense = await dense_search(
            query, self.session, top_k=top_k * 4, collection=KB_COLLECTION
        )
        sparse = await sparse_search(
            query, self.session, top_k=top_k * 4, collection=KB_COLLECTION
        )
        fused = reciprocal_rank_fusion([dense, sparse], top_k=top_k * 2)
        if self.rerank_results:
            from src.retrieval.reranker import rerank

            fused = rerank(query, fused, top_k=top_k)
        entries = []
        for r in fused[:top_k]:
            m = re.search(r"(CWE-\d+):\s*(.+)", r.content)
            entries.append(
                KBEntry(
                    id=m.group(1) if m else f"chunk-{r.chunk_id}",
                    title=m.group(2).splitlines()[0] if m else r.document_name,
                    text=r.content,
                    score=r.score,
                )
            )
        return entries
