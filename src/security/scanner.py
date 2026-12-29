"""Scan orchestration: walk the tree, run every scanner, merge and rank."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from src.security.findings import Finding, deduplicate
from src.security.scanners import external
from src.security.scanners.base import (
    is_excluded,
    iter_source_files,
    load_ignore_patterns,
)
from src.security.scanners.patterns import scan_config, scan_dockerfile, scan_js
from src.security.scanners.python_ast import scan_python
from src.security.scanners.secrets import scan_secrets

LANGUAGE_SCANNERS = {
    "python": [scan_python],
    "js": [scan_js],
    "dockerfile": [scan_dockerfile],
    "config": [scan_config],
}


@dataclass
class ScanResult:
    root: str
    findings: list[Finding]
    files_scanned: int
    duration_ms: float
    scanners: list[str]
    errors: list[str] = field(default_factory=list)


def scan_path(
    root: str | Path,
    use_semgrep: bool = False,
    semgrep_config: str | None = None,
    use_bandit: bool = False,
    exclude: list[str] | None = None,
) -> ScanResult:
    start = time.perf_counter()
    root = Path(root).resolve()
    if not root.exists():
        raise FileNotFoundError(root)

    findings: list[Finding] = []
    files = 0
    for sf in iter_source_files(root, exclude=exclude):
        files += 1
        findings.extend(scan_secrets(sf))
        for scanner in LANGUAGE_SCANNERS.get(sf.language, []):
            findings.extend(scanner(sf))

    scanners = ["builtin"]
    errors: list[str] = []
    scan_dir = root if root.is_dir() else root.parent
    if use_semgrep:
        try:
            findings.extend(external.run_semgrep(scan_dir, semgrep_config))
            scanners.append("semgrep")
        except Exception as e:  # noqa: BLE001 — external tools must never kill the scan
            errors.append(str(e))
    if use_bandit:
        try:
            findings.extend(external.run_bandit(scan_dir))
            scanners.append("bandit")
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))

    # External tools walk the tree themselves; apply the same exclusions afterwards.
    patterns = (exclude or []) + load_ignore_patterns(scan_dir)
    if patterns:
        findings = [f for f in findings if not is_excluded(f.file, patterns)]

    return ScanResult(
        root=str(root),
        findings=deduplicate(findings),
        files_scanned=files,
        duration_ms=round((time.perf_counter() - start) * 1000, 1),
        scanners=scanners,
        errors=errors,
    )
