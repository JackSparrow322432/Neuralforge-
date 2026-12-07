"""Core data model for the Security AI auditor.

A ``Finding`` is what a scanner produces: a candidate weakness at a location.
A ``Triage`` is what the LLM adds on top: a verdict, an explanation grounded in
the CWE knowledge base, and a suggested fix. Scanners are cheap and noisy;
triage is expensive and precise — the same two-stage idea as retrieval +
reranking in NeuralForge.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(
        cls, value: str | Severity | None, default: Severity | None = None
    ) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return default or cls.MEDIUM


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"


@dataclass
class Triage:
    verdict: Verdict
    severity: Severity
    confidence: float
    explanation: str
    fix: str = ""
    references: list[str] = field(default_factory=list)
    grounded: bool = True  # every reference exists in the retrieved KB context
    model: str = ""


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    cwe: str  # e.g. "CWE-89"
    file: str  # path relative to the scan root, POSIX separators
    line: int
    message: str
    snippet: str = ""
    end_line: int | None = None
    scanner: str = "builtin"
    confidence: str = "medium"  # scanner's own confidence: low / medium / high
    owasp: str = ""  # e.g. "A03:2021 Injection"
    also_reported_by: list[str] = field(default_factory=list)
    triage: Triage | None = None

    @property
    def fingerprint(self) -> str:
        """Stable id used for dedup and for SARIF partialFingerprints.

        Uses the snippet rather than the line number, so moving code around
        does not create a "new" finding.
        """
        basis = f"{self.cwe}|{self.file}|{' '.join(self.snippet.split())}"
        return hashlib.sha256(basis.encode()).hexdigest()[:16]

    @property
    def effective_severity(self) -> Severity:
        return self.triage.severity if self.triage else self.severity

    @property
    def is_suppressed(self) -> bool:
        return bool(self.triage and self.triage.verdict == Verdict.FALSE_POSITIVE)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["fingerprint"] = self.fingerprint
        if self.triage:
            data["triage"]["verdict"] = self.triage.verdict.value
            data["triage"]["severity"] = self.triage.severity.value
        return data


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge findings that point at the same weakness on the same line.

    When Semgrep, Bandit and the built-in rules all flag one ``eval()``, the
    report should show one finding that "3 scanners agree on" — agreement is
    itself a useful signal for triage.
    """
    merged: dict[tuple[str, str, int], Finding] = {}
    for f in sorted(findings, key=lambda x: -x.severity.rank):
        key = (f.cwe, f.file, f.line)
        if key in merged:
            keep = merged[key]
            if f.scanner != keep.scanner and f.scanner not in keep.also_reported_by:
                keep.also_reported_by.append(f.scanner)
        else:
            merged[key] = f
    return sorted(merged.values(), key=lambda x: (-x.severity.rank, x.file, x.line))
