"""Load the CWE knowledge base into NeuralForge (collection ``security-kb``).

Reuses the standard ingestion pipeline: markdown-aware chunking (one chunk per
CWE entry), BGE embeddings, pgvector storage. Idempotent: re-running after the
file changes replaces the previous version.
"""

from __future__ import annotations

import hashlib

from sqlalchemy import delete, select

from src.ingestion.chunker import MarkdownChunker
from src.ingestion.embedder import embed_documents
from src.models.database import Chunk, Document, SessionLocal, init_db
from src.security.knowledge import KB_COLLECTION, KB_PATH


async def ingest_security_kb() -> int:
    await init_db()
    raw = KB_PATH.read_bytes()
    content_hash = hashlib.sha256(raw).hexdigest()
    chunks = MarkdownChunker().chunk(raw.decode("utf-8"))
    chunks = [c for c in chunks if c.content.startswith("## CWE-")]

    async with SessionLocal() as session:
        existing = (
            (
                await session.execute(
                    select(Document).where(
                        Document.collection == KB_COLLECTION,
                        Document.filename == KB_PATH.name,
                    )
                )
            )
            .scalars()
            .all()
        )
        if any(d.content_hash == content_hash for d in existing):
            return 0
        if existing:
            await session.execute(
                delete(Document).where(Document.id.in_([d.id for d in existing]))
            )

        embeddings = embed_documents([c.content for c in chunks])
        doc = Document(
            filename=KB_PATH.name,
            source_type="markdown",
            content_hash=content_hash,
            collection=KB_COLLECTION,
            total_chunks=len(chunks),
            metadata_={"kind": "cwe-kb"},
        )
        session.add(doc)
        await session.flush()
        for c, emb in zip(chunks, embeddings):
            session.add(
                Chunk(
                    document_id=doc.id,
                    content=c.content,
                    chunk_index=c.index,
                    chunking_strategy=c.strategy,
                    token_count=c.token_count,
                    embedding=emb.tolist(),
                    metadata_={"cwe": c.content.split(":")[0][3:]},
                )
            )
        await session.commit()
    return len(chunks)
