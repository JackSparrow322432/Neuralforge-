"""Command line entry point.

python -m src.security scan ./my-repo                      # fast, offline, no LLM
python -m src.security scan ./my-repo --triage --lang ru   # + LLM triage (Ollama by default)
python -m src.security scan . --format sarif --out reports --fail-on high   # CI
python -m src.security kb-ingest                           # load the CWE KB into Postgres
python -m src.security serve                               # local web app on 127.0.0.1:8765
python -m src.security api-key                             # key for the /v1 API
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from src.security.findings import Severity
from src.security.report import summary, to_json, to_markdown, to_sarif
from src.security.scanner import scan_path

RENDERERS = {
    "md": (to_markdown, "security-report.md"),
    "json": (to_json, "security-report.json"),
    "sarif": (to_sarif, "security-report.sarif"),
}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m src.security", description="NeuralForge Security AI auditor"
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a directory or file")
    s.add_argument("path")
    s.add_argument("--triage", action="store_true", help="review findings with an LLM")
    s.add_argument(
        "--lang", default="ru", help="language of triage explanations (ru, en, kk)"
    )
    s.add_argument(
        "--max-triage", type=int, default=50, help="max findings sent to the LLM"
    )
    s.add_argument(
        "--semgrep",
        nargs="?",
        const="p/default",
        default=None,
        metavar="CONFIG",
        help="also run Semgrep (optionally with a config / registry pack)",
    )
    s.add_argument(
        "--bandit", action="store_true", help="also run Bandit on Python code"
    )
    s.add_argument("--min-severity", default="low", choices=[x.value for x in Severity])
    s.add_argument("--format", default="md", help="comma-separated: md,json,sarif")
    s.add_argument(
        "--out",
        default=None,
        help="directory for report files (default: print markdown)",
    )
    s.add_argument(
        "--fail-on",
        default=None,
        choices=[x.value for x in Severity],
        help="exit 1 if an open finding at or above this severity remains",
    )

    w = sub.add_parser("serve", help="local web app (http://127.0.0.1:8765)")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--no-browser", action="store_true", help="do not open the browser")
    w.add_argument("--model", default=None, help="Ollama model for chat and API, e.g. deepseek-r1:14b")

    k = sub.add_parser("api-key", help="show (or --rotate) the local API key")
    k.add_argument("--rotate", action="store_true", help="create a new key; old clients stop working")

    sub.add_parser(
        "kb-ingest",
        help="ingest the CWE knowledge base into the security-kb collection",
    )
    return p


async def _triage(result, args) -> None:
    from src.security.knowledge import LocalKnowledge
    from src.security.llm import client_from_env
    from src.security.triage import TriageConfig, triage_all

    llm = client_from_env()
    print(f"Triage with {llm.model} …", file=sys.stderr)
    await triage_all(
        result.findings,
        result.root,
        llm,
        LocalKnowledge(),
        TriageConfig(language=args.lang, max_findings=args.max_triage),
    )


def cmd_scan(args) -> int:
    result = scan_path(
        args.path,
        use_semgrep=args.semgrep is not None,
        semgrep_config=args.semgrep,
        use_bandit=args.bandit,
    )
    floor = Severity(args.min_severity).rank
    result.findings = [f for f in result.findings if f.severity.rank >= floor]
    if args.triage and result.findings:
        asyncio.run(_triage(result, args))

    formats = [x.strip() for x in args.format.split(",") if x.strip()]
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            render, name = RENDERERS[fmt]
            (out / name).write_text(render(result), encoding="utf-8")
            print(f"wrote {out / name}", file=sys.stderr)
    else:
        render = RENDERERS[formats[0]][0] if formats else to_markdown
        print(render(result))

    s = summary(result.findings)
    print(
        f"{s['active']} open findings ({', '.join(f'{k}: {v}' for k, v in s['by_severity'].items() if v)}) "
        f"in {result.files_scanned} files",
        file=sys.stderr,
    )
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(
            f.effective_severity.rank >= threshold
            for f in result.findings
            if not f.is_suppressed
        ):
            return 1
    return 0


async def cmd_kb_ingest() -> int:
    from src.security.ingest_kb import ingest_security_kb

    n = await ingest_security_kb()
    print(f"security-kb: {n} chunks ingested")
    return 0


def _utf8_console() -> None:
    """Windows consoles default to cp1251/cp866; reports contain emoji and Cyrillic."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    args = _parser().parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "serve":
        from src.security.webapp import serve

        serve(port=args.port, open_browser=not args.no_browser, model=args.model)
        return 0
    if args.command == "api-key":
        from src.security.openai_api import key_file, load_or_create_api_key

        if args.rotate and key_file().is_file():
            key_file().unlink()
        print(load_or_create_api_key())
        print(f"(stored in {key_file()}; base_url http://127.0.0.1:8765/v1)", file=sys.stderr)
        return 0
    return asyncio.run(cmd_kb_ingest())


if __name__ == "__main__":
    sys.exit(main())
