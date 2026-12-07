"""Report renderers: Markdown (humans), JSON (APIs), SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
from collections import Counter

from src.security.findings import Finding, Severity, Verdict
from src.security.scanner import ScanResult

TOOL_NAME = "NeuralForge Security AI"
TOOL_VERSION = "0.1.0"
TOOL_URI = "https://github.com/JackSparrow322432/Neuralforge-"

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub uses properties.security-severity (CVSS-like 0-10) to bucket alerts
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}
VERDICT_LABEL = {
    Verdict.TRUE_POSITIVE: "✅ confirmed",
    Verdict.FALSE_POSITIVE: "➖ false positive",
    Verdict.NEEDS_REVIEW: "❔ needs review",
}


def cwe_url(cwe: str) -> str:
    num = cwe.split("-")[-1]
    return (
        f"https://cwe.mitre.org/data/definitions/{num}.html"
        if num.isdigit()
        else TOOL_URI
    )


def summary(findings: list[Finding]) -> dict:
    active = [f for f in findings if not f.is_suppressed]
    by_sev = Counter(f.effective_severity.value for f in active)
    triaged = [f for f in findings if f.triage]
    return {
        "total": len(findings),
        "active": len(active),
        "suppressed_false_positives": len(findings) - len(active),
        "by_severity": {s.value: by_sev.get(s.value, 0) for s in Severity},
        "triaged": len(triaged),
        "ungrounded_triage": sum(1 for f in triaged if not f.triage.grounded),
    }


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
            "root": result.root,
            "files_scanned": result.files_scanned,
            "duration_ms": result.duration_ms,
            "scanners": result.scanners,
            "errors": result.errors,
            "summary": summary(result.findings),
            "findings": [f.to_dict() for f in result.findings],
        },
        ensure_ascii=False,
        indent=2,
    )


def to_markdown(result: ScanResult, show_suppressed: bool = False) -> str:
    s = summary(result.findings)
    out = [
        f"# {TOOL_NAME} — audit report",
        "",
        f"**Target:** `{result.root}`  ",
        f"**Files scanned:** {result.files_scanned} · **Scanners:** {', '.join(result.scanners)} · "
        f"**Time:** {result.duration_ms / 1000:.1f}s",
        "",
        "| Severity | Open findings |",
        "|---|---|",
    ]
    out += [
        f"| {ICON[sev]} {sev.value} | {s['by_severity'][sev.value]} |"
        for sev in Severity
    ]
    if s["triaged"]:
        out += [
            "",
            f"LLM triage: {s['triaged']} reviewed, {s['suppressed_false_positives']} marked as "
            f"false positive, {s['ungrounded_triage']} with ungrounded citations.",
        ]
    if result.errors:
        out += ["", "**Scanner errors:** " + "; ".join(result.errors)]

    shown = [f for f in result.findings if show_suppressed or not f.is_suppressed]
    if not shown:
        out += ["", "No open findings. 🎉"]
        return "\n".join(out) + "\n"

    out += [
        "",
        "## Overview",
        "",
        "| # | Severity | Issue | Location | CWE | Triage |",
        "|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(shown, 1):
        verdict = VERDICT_LABEL[f.triage.verdict] if f.triage else "—"
        out.append(
            f"| {i} | {ICON[f.effective_severity]} {f.effective_severity.value} | {f.title} | "
            f"`{f.file}:{f.line}` | [{f.cwe}]({cwe_url(f.cwe)}) | {verdict} |"
        )

    out += ["", "## Details"]
    for i, f in enumerate(shown, 1):
        scanners = ", ".join([f.scanner, *f.also_reported_by])
        out += [
            "",
            f"### {i}. {f.title} — `{f.file}:{f.line}`",
            "",
            f"{ICON[f.effective_severity]} **{f.effective_severity.value}** · {f.cwe} · "
            f"{f.owasp or 'OWASP n/a'} · rule `{f.rule_id}` · found by {scanners}",
            "",
            "```",
            f.snippet.replace("```", "ʼʼʼ"),
            "```",
            "",
            f.message,
        ]
        if f.triage:
            t = f.triage
            grounded = (
                "" if t.grounded else " ⚠️ cited sources outside the knowledge base"
            )
            out += [
                "",
                f"**Triage:** {VERDICT_LABEL[t.verdict]} (confidence {t.confidence:.0%}, "
                f"{t.model}){grounded}",
                "",
                t.explanation,
            ]
            if t.fix:
                out += ["", "**Fix:**", "", t.fix]
            if t.references:
                out += [
                    "",
                    "References: "
                    + ", ".join(f"[{r}]({cwe_url(r)})" for r in t.references),
                ]
    return "\n".join(out) + "\n"


def to_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        if f.rule_id not in rules:
            tags = ["security", f.cwe] + ([f.owasp] if f.owasp else [])
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.message},
                "helpUri": cwe_url(f.cwe),
                "properties": {
                    "tags": tags,
                    "security-severity": SECURITY_SEVERITY[f.severity],
                },
            }
        message = f.message
        props: dict = {
            "scanner": f.scanner,
            "also_reported_by": f.also_reported_by,
            "security-severity": SECURITY_SEVERITY[f.effective_severity],
        }
        if f.triage:
            message += f"\n\nTriage ({f.triage.verdict.value}, {f.triage.confidence:.0%}): {f.triage.explanation}"
            if f.triage.fix:
                message += f"\n\nFix: {f.triage.fix}"
            props["triage"] = {
                "verdict": f.triage.verdict.value,
                "confidence": f.triage.confidence,
                "grounded": f.triage.grounded,
                "model": f.triage.model,
            }
        item = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.effective_severity],
            "message": {"text": message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {
                            "startLine": f.line,
                            "endLine": f.end_line or f.line,
                        },
                    }
                }
            ],
            "partialFingerprints": {"neuralforge/v1": f.fingerprint},
            "properties": props,
        }
        if f.is_suppressed:
            item["suppressions"] = [
                {"kind": "external", "justification": f.triage.explanation[:500]}
            ]
        results.append(item)

    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": TOOL_NAME,
                            "version": TOOL_VERSION,
                            "informationUri": TOOL_URI,
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        },
        ensure_ascii=False,
        indent=2,
    )
