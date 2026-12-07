"""Shared helpers for scanners: file walking, language detection, suppressions."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    "htmlcov",
    ".tox",
    "vendor",
    ".idea",
    ".vscode",
}
MAX_FILE_BYTES = 1_000_000

PYTHON_EXT = {".py", ".pyw"}
JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte"}
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg", ".properties", ".conf", ".json"}
TEXT_EXT = (
    PYTHON_EXT
    | JS_EXT
    | CONFIG_EXT
    | {
        ".env",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".rb",
        ".php",
        ".go",
        ".java",
        ".kt",
        ".cs",
        ".rs",
        ".md",
        ".txt",
        ".html",
        ".htm",
        ".xml",
        ".sql",
        ".tf",
        ".dart",
        ".swift",
    }
)

# Inline suppression markers. ``nosec`` is honoured for Bandit compatibility.
SUPPRESS_MARKERS = ("nf-sec: ignore", "nf-sec:ignore", "nosec")

# Files where a hard-coded value is usually documentation, not a leak.
EXAMPLE_HINTS = (".example", ".sample", ".template", ".dist", "example.", "sample.")
TEST_DIR_HINTS = (
    "test",
    "tests",
    "__tests__",
    "spec",
    "fixtures",
    "testdata",
    "examples",
    "docs",
)
DOC_EXT = {".md", ".rst", ".txt"}
IGNORE_FILE = ".nfsecignore"
LOCALE_DIR_HINTS = {
    "i18n",
    "l10n",
    "locale",
    "locales",
    "lang",
    "langs",
    "translations",
}


@dataclass
class SourceFile:
    path: Path  # absolute
    rel: str  # POSIX path relative to the scan root
    language: str  # python | js | config | dockerfile | env | text
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    @property
    def is_example_or_test(self) -> bool:
        name = self.path.name.lower()
        parts = {p.lower() for p in Path(self.rel).parts[:-1]}
        return (
            any(h in name for h in EXAMPLE_HINTS)
            or any(h in name for h in (".spec.", ".test.", "_test.", "test_"))
            or bool(parts & set(TEST_DIR_HINTS))
            or self.path.suffix.lower() in DOC_EXT
        )


def is_locale_file(rel: str) -> bool:
    """Translation catalogues hold UI text such as "Password", not credentials."""
    return bool({p.lower() for p in Path(rel).parts[:-1]} & LOCALE_DIR_HINTS)


def detect_language(path: Path) -> str | None:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or suffix == ".dockerfile"
    ):
        return "dockerfile"
    if name == ".env" or name.startswith(".env.") or suffix == ".env":
        return "env"
    if suffix in PYTHON_EXT:
        return "python"
    if suffix in JS_EXT:
        return "js"
    if suffix in CONFIG_EXT:
        return "config"
    if suffix in TEXT_EXT:
        return "text"
    return None


def load_ignore_patterns(root: Path) -> list[str]:
    """Glob patterns from ``.nfsecignore`` (one per line, ``#`` comments), gitignore-like."""
    path = root / IGNORE_FILE
    if not root.is_dir() or not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line.rstrip("/") + ("/*" if line.endswith("/") else ""))
    return patterns


def is_excluded(rel: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") for p in patterns
    )


def iter_source_files(
    root: Path, extra_skip: set[str] | None = None, exclude: list[str] | None = None
) -> Iterator[SourceFile]:
    """Yield readable text files under ``root``.

    Symlinks are never followed: a repository (or an uploaded archive) could
    otherwise point the scanner at files outside the scan root.
    """
    root = root.resolve()
    patterns = (exclude or []) + load_ignore_patterns(root)
    skip = SKIP_DIRS | (extra_skip or set())
    if root.is_file():
        candidates: Iterator[tuple[Path, Path]] = iter([(root.parent, root)])
    else:
        candidates = _walk(root, skip)

    for base, path in candidates:
        if path.is_symlink():
            continue
        rel = path.relative_to(base).as_posix()
        if patterns and is_excluded(rel, patterns):
            continue
        language = detect_language(path)
        if language is None:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue  # binary
        if ".min." in path.name.lower() or ".bundle." in path.name.lower():
            continue  # minified vendor code: unreadable findings, not the project's code
        yield SourceFile(
            path=path,
            rel=rel,
            language=language,
            text=raw.decode("utf-8", errors="replace"),
        )


def _walk(root: Path, skip: set[str]) -> Iterator[tuple[Path, Path]]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for name in sorted(filenames):
            yield root, Path(dirpath) / name


def is_suppressed(line: str) -> bool:
    lowered = line.lower()
    return any(marker in lowered for marker in SUPPRESS_MARKERS)


def clip(line: str, limit: int = 200) -> str:
    line = line.strip()
    return line if len(line) <= limit else line[: limit - 1] + "…"
