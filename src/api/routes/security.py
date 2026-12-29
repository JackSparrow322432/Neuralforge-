"""Security AI API: upload a repository archive, get an audit report."""

from __future__ import annotations

import json
import tempfile
import zipfile
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from src.security.archive import UnsafeArchiveError, safe_extract_zip
from src.security.report import to_json
from src.security.scanner import scan_path

router = APIRouter()
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


@router.post("/security/scan")
async def scan_archive(
    file: UploadFile = File(..., description="ZIP archive of the repository"),
    triage: bool = Form(default=False),
    lang: str = Form(default="ru"),
    max_triage: int = Form(default=30, ge=1, le=200),
):
    """Scan an uploaded ZIP. With ``triage=true`` findings are reviewed by the LLM."""
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Upload a .zip archive.")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Archive larger than 50 MB.")

    with tempfile.TemporaryDirectory(prefix="nf-sec-") as tmp:
        archive = Path(tmp) / "upload.zip"
        archive.write_bytes(data)
        src = Path(tmp) / "src"
        try:
            safe_extract_zip(archive, src)
        except (UnsafeArchiveError, zipfile.BadZipFile) as e:
            raise HTTPException(status_code=400, detail=f"Rejected archive: {e}") from e

        result = scan_path(src)
        result.root = file.filename or "upload.zip"  # do not leak server temp paths
        if triage and result.findings:
            from src.security.knowledge import LocalKnowledge
            from src.security.llm import client_from_env
            from src.security.triage import TriageConfig, triage_all

            await triage_all(
                result.findings,
                src,
                client_from_env(),
                LocalKnowledge(),
                TriageConfig(language=lang, max_findings=max_triage),
            )
        return json.loads(to_json(result))


@router.post("/security/kb/ingest")
async def ingest_kb():
    """Load (or refresh) the CWE knowledge base into the ``security-kb`` collection."""
    from src.security.ingest_kb import ingest_security_kb

    return {"collection": "security-kb", "chunks_ingested": await ingest_security_kb()}
