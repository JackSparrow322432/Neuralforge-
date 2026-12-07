"""Local web app: scanning, ZIP upload and the localhost hardening."""

import io
import time
import zipfile

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from src.security.benchmark import BENCH_DIR  # noqa: E402
from src.security.webapp import create_app  # noqa: E402

TOKEN = "test-token"
H = {"X-NF-Token": TOKEN}


@pytest.fixture()
def client():
    return TestClient(create_app(TOKEN), base_url="http://127.0.0.1:8765")


def _wait(client, job_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        j = client.get(f"/api/jobs/{job_id}", headers=H).json()
        if j["stage"] in {"done", "error"}:
            return j
        time.sleep(0.1)
    raise AssertionError("job did not finish")


def test_index_embeds_token_and_sets_csp(client):
    r = client.get("/")
    assert r.status_code == 200
    assert TOKEN in r.text and "__NF_TOKEN__" not in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_api_requires_token(client):
    assert client.get("/api/status").status_code == 403
    assert client.post("/api/scan", data={"path": str(BENCH_DIR)}).status_code == 403


def test_rejects_foreign_host_header():
    c = TestClient(create_app(TOKEN), base_url="http://evil.example:8765")
    assert c.get("/").status_code == 403
    assert c.get("/api/status", headers=H).status_code == 403


def test_scan_folder(client):
    job = client.post("/api/scan", data={"path": str(BENCH_DIR)}, headers=H).json()
    j = _wait(client, job["id"])
    assert j["stage"] == "done", j
    cwes = {f["cwe"] for f in j["report"]["findings"]}
    assert "CWE-89" in cwes and "CWE-78" in cwes
    md = client.get(f"/api/jobs/{job['id']}/report.md", headers=H)
    assert md.status_code == 200 and "audit report" in md.text
    sarif = client.get(f"/api/jobs/{job['id']}/report.sarif", headers=H)
    assert sarif.json()["version"] == "2.1.0"


def test_scan_zip_hides_temp_path(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "import os\nos.system('ping ' + input())\n")
    files = {"file": ("demo.zip", buf.getvalue(), "application/zip")}
    job = client.post("/api/scan", files=files, headers=H).json()
    j = _wait(client, job["id"])
    assert j["stage"] == "done"
    assert j["report"]["root"] == "demo.zip"
    assert any(f["cwe"] == "CWE-78" for f in j["report"]["findings"])


def test_zip_slip_rejected(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.py", "x = 1\n")
    files = {"file": ("evil.zip", buf.getvalue(), "application/zip")}
    r = client.post("/api/scan", files=files, headers=H)
    assert r.status_code == 400


def test_missing_path(client):
    r = client.post("/api/scan", data={"path": "/no/such/dir"}, headers=H)
    assert r.status_code == 400


def test_triage_with_dead_llm_is_reported(client, monkeypatch):
    monkeypatch.setenv("NF_LLM_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("NF_LLM_TIMEOUT", "1")
    data = {"path": str(BENCH_DIR / "python"), "triage": "true", "max_triage": "3"}
    job = client.post("/api/scan", data=data, headers=H).json()
    j = _wait(client, job["id"])
    assert j["stage"] == "done" and j["done"] == 3
    assert any("Every LLM call failed" in e for e in j["report"]["errors"])
