"""Adapters for established open-source SAST tools.

The built-in rules are a teaching baseline. Semgrep and Bandit have years of
community rules behind them; when they are installed, their results are
normalised into ``Finding`` objects, merged with ours and sent through the
same triage. Both are optional — the auditor works without them.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from src.security.findings import Finding, Severity
from src.security.scanners.base import SKIP_DIRS, clip

SEMGREP_SEVERITY = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}
BANDIT_SEVERITY = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class ExternalScannerError(RuntimeError):
    pass


def available(tool: str) -> bool:
    return shutil.which(tool) is not None


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return (
            p if not p.is_absolute() else p.resolve().relative_to(root.resolve())
        ).as_posix()
    except ValueError:
        return p.as_posix()


def _first_cwe(values) -> str:
    if isinstance(values, str):
        values = [values]
    for v in values or []:
        token = str(v).split(":")[0].strip().upper()
        if token.startswith("CWE-"):
            return token
    return "CWE-unknown"


def run_semgrep(
    root: Path, config: str | None = None, timeout: int = 600
) -> list[Finding]:
    """Run Semgrep with ``config`` (registry pack like ``p/owasp-top-ten`` or a local rules dir).

    Registry packs need network access; metrics are always turned off.
    """
    if not available("semgrep"):
        raise ExternalScannerError("semgrep is not installed (pip install semgrep)")
    config = config or os.getenv("NF_SEMGREP_CONFIG", "p/default")
    cmd = [
        "semgrep",
        "scan",
        "--config",
        config,
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
    ]
    for d in sorted(SKIP_DIRS):
        cmd += ["--exclude", d]
    cmd.append(str(root))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise ExternalScannerError(f"semgrep failed: {proc.stderr.strip()[:500]}")
    data = json.loads(proc.stdout)

    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        owasp = meta.get("owasp", "")
        findings.append(
            Finding(
                rule_id=f"semgrep.{r.get('check_id', 'unknown')}",
                title=(extra.get("message", "") or r.get("check_id", "")).split(".")[0][
                    :120
                ],
                severity=SEMGREP_SEVERITY.get(
                    extra.get("severity", ""), Severity.MEDIUM
                ),
                cwe=_first_cwe(meta.get("cwe")),
                file=_rel(r.get("path", ""), root),
                line=int(r.get("start", {}).get("line", 1)),
                end_line=int(r.get("end", {}).get("line", 0)) or None,
                message=extra.get("message", ""),
                snippet=clip(extra.get("lines", "")),
                scanner="semgrep",
                confidence=str(meta.get("confidence", "medium")).lower(),
                owasp=owasp[0] if isinstance(owasp, list) and owasp else str(owasp),
            )
        )
    return findings


# B101 assert_used, B404 "import subprocess" and B603 "subprocess without shell"
# are review notes, not vulnerabilities; our own rules cover the dangerous cases.
BANDIT_DEFAULT_SKIPS = "B101,B404,B603"


# Bandit's CWE tags are coarse (eval → CWE-78, yaml.load → CWE-20). Normalise the
# common ones so findings merge with ours and match the knowledge base.
BANDIT_CWE_OVERRIDES = {
    "B301": "CWE-502",
    "B302": "CWE-502",
    "B403": "CWE-502",
    "B506": "CWE-502",
    "B307": "CWE-95",
    "B102": "CWE-95",
    "B311": "CWE-338",
    "B324": "CWE-327",
    "B303": "CWE-327",
    "B501": "CWE-295",
    "B201": "CWE-489",
    "B608": "CWE-89",
}


def _bandit_line(code: str, line_number: int) -> str:
    for raw in (code or "").splitlines():
        num, _, rest = raw.partition(" ")
        if num.isdigit() and int(num) == line_number:
            return rest
    return ""


def run_bandit(
    root: Path, timeout: int = 600, skips: str = BANDIT_DEFAULT_SKIPS
) -> list[Finding]:
    if not available("bandit"):
        raise ExternalScannerError("bandit is not installed (pip install bandit)")
    excludes = ",".join(str(root / d) for d in sorted(SKIP_DIRS | {"tests", "test"}))
    cmd = [
        "bandit",
        "-r",
        str(root),
        "-f",
        "json",
        "-q",
        "-x",
        excludes,
        "--skip",
        skips,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if not proc.stdout.strip():
        raise ExternalScannerError(f"bandit failed: {proc.stderr.strip()[:500]}")
    data = json.loads(proc.stdout)

    findings = []
    for r in data.get("results", []):
        cwe = r.get("issue_cwe") or {}
        test_id = r.get("test_id", "")
        cwe_id = BANDIT_CWE_OVERRIDES.get(test_id) or (
            f"CWE-{cwe['id']}" if cwe.get("id") else "CWE-unknown"
        )
        findings.append(
            Finding(
                rule_id=f"bandit.{r.get('test_id', '')}.{r.get('test_name', '')}",
                title=r.get("test_name", "").replace("_", " "),
                severity=BANDIT_SEVERITY.get(
                    r.get("issue_severity", ""), Severity.MEDIUM
                ),
                cwe=cwe_id,
                file=_rel(r.get("filename", ""), root),
                line=int(r.get("line_number", 1)),
                message=r.get("issue_text", ""),
                snippet=clip(
                    _bandit_line(r.get("code", ""), int(r.get("line_number", 1)))
                ),
                scanner="bandit",
                confidence=str(r.get("issue_confidence", "medium")).lower(),
            )
        )
    return findings
