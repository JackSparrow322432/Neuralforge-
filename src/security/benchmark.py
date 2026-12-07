"""Precision / recall of the auditor on a labelled corpus.

Labels are per file: the set of CWEs it must produce (empty for safe twins).
Scored at (file, CWE) granularity:
- TP: an expected CWE was reported in that file
- FN: an expected CWE was missed
- FP: a CWE was reported that the file is not labelled with

With triage enabled, findings the LLM marks false_positive are removed before
scoring, so the two runs show exactly what triage buys (precision) and what it
costs (recall lost to wrong suppressions).
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from src.security.findings import Finding

BENCH_DIR = (
    Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "security_bench"
)


@dataclass
class BenchScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    false_positives: list[str] = field(default_factory=list)
    misses: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


def load_expected(bench_dir: Path = BENCH_DIR) -> dict[str, set[str]]:
    data = json.loads((bench_dir / "expected.json").read_text(encoding="utf-8"))
    return {k: set(v) for k, v in data.items()}


def score(
    findings: list[Finding], expected: dict[str, set[str]], drop_suppressed: bool = True
) -> dict[str, BenchScore]:
    """Return scores keyed by group (first path segment) plus ``overall``."""
    reported: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.file in expected and not (drop_suppressed and f.is_suppressed):
            reported[f.file].add(f.cwe)

    scores: dict[str, BenchScore] = defaultdict(BenchScore)
    for file, want in expected.items():
        got = reported.get(file, set())
        for group in (file.split("/")[0], "overall"):
            s = scores[group]
            s.tp += len(want & got)
            s.fn += len(want - got)
            s.fp += len(got - want)
            s.misses += [f"{file} {c}" for c in sorted(want - got)]
            s.false_positives += [f"{file} {c}" for c in sorted(got - want)]
    return dict(scores)


def to_markdown(scores: dict[str, BenchScore], title: str) -> str:
    rows = [
        f"### {title}",
        "",
        "| Group | Precision | Recall | F1 | TP | FP | FN |",
        "|---|---|---|---|---|---|---|",
    ]
    for group in sorted(scores, key=lambda g: (g == "overall", g)):
        s = scores[group]
        name = f"**{group}**" if group == "overall" else group
        rows.append(
            f"| {name} | {s.precision:.2f} | {s.recall:.2f} | {s.f1:.2f} | {s.tp} | {s.fp} | {s.fn} |"
        )
    overall = scores.get("overall")
    if overall and (overall.misses or overall.false_positives):
        rows += [
            "",
            "Missed: " + (", ".join(overall.misses) or "—"),
            "",
            "False positives: " + (", ".join(overall.false_positives) or "—"),
        ]
    return "\n".join(rows) + "\n"
