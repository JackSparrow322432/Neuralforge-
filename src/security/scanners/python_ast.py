"""Python rules implemented on the AST rather than with regexes.

Working on the syntax tree lets a rule tell ``eval("1+1")`` (constant, fine)
from ``eval(user_input)`` (dangerous), and ``text("SELECT 1")`` from
``text(f"SELECT {col}")`` — the difference between a usable tool and noise.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass

from src.security.findings import Finding, Severity
from src.security.scanners.base import SourceFile, clip, is_suppressed

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A05 = "A05:2021 Security Misconfiguration"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"

SQL_SINKS = {
    "execute",
    "executemany",
    "executescript",
    "raw",
    "text",
    "exec_driver_sql",
    "mogrify",
}
SECRETISH_NAMES = (
    "token",
    "secret",
    "password",
    "passwd",
    "otp",
    "nonce",
    "salt",
    "api_key",
    "session",
)


@dataclass
class _Hit:
    node: ast.AST
    rule_id: str
    title: str
    severity: Severity
    cwe: str
    owasp: str
    message: str
    confidence: str = "medium"


def _resolve_aliases(tree: ast.AST) -> dict[str, str]:
    """Map local names to their import origin: ``from yaml import load as l`` → l: yaml.load."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = (
                    a.name if a.asname else a.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func, aliases) + "()")
    else:
        return ""
    return ".".join(reversed(parts))


def _is_constant(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_constant(e) for e in node.elts)
    if isinstance(node, ast.BinOp):
        return _is_constant(node.left) and _is_constant(node.right)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    return False


def _is_dynamic_string(node: ast.AST) -> bool:
    """True for f-strings, ``"..." % x``, ``"...".format(x)`` and ``"..." + x``."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return not _is_constant(node)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return isinstance(node.func.value, ast.Constant) and bool(
            node.args or node.keywords
        )
    return False


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _first_arg(call: ast.Call) -> ast.expr | None:
    return call.args[0] if call.args else None


# --------------------------------------------------------------------------- rules


def _rule_eval(call: ast.Call, name: str) -> _Hit | None:
    if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and not _is_constant(
        _first_arg(call)
    ):
        return _Hit(
            call,
            "python.code-injection.eval",
            "Dynamic code execution",
            Severity.HIGH,
            "CWE-95",
            A03,
            f"{name}() on a non-constant value can execute attacker-controlled code.",
        )
    return None


def _rule_deserialization(call: ast.Call, name: str) -> _Hit | None:
    if name in {
        "pickle.loads",
        "pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "dill.loads",
        "dill.load",
        "marshal.loads",
        "marshal.load",
        "shelve.open",
        "jsonpickle.decode",
    }:
        return _Hit(
            call,
            "python.deserialization.pickle",
            "Unsafe deserialization",
            Severity.HIGH,
            "CWE-502",
            A08,
            f"{name}() on untrusted data allows remote code execution.",
        )
    if name in {"yaml.load", "yaml.load_all"}:
        loader = _kw(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
        loader_name = _dotted(loader, {}) if loader is not None else ""
        if not loader_name.endswith(("SafeLoader", "CSafeLoader", "BaseLoader")):
            return _Hit(
                call,
                "python.deserialization.yaml-load",
                "yaml.load without SafeLoader",
                Severity.HIGH,
                "CWE-502",
                A08,
                "yaml.load can construct arbitrary Python objects; use yaml.safe_load().",
            )
    if name in {"yaml.unsafe_load", "yaml.full_load"}:
        return _Hit(
            call,
            "python.deserialization.yaml-load",
            "Unsafe YAML loader",
            Severity.HIGH,
            "CWE-502",
            A08,
            f"{name}() constructs Python objects; use yaml.safe_load().",
        )
    return None


def _rule_command_injection(call: ast.Call, name: str) -> _Hit | None:
    arg = _first_arg(call)
    if (
        name.startswith("subprocess.")
        and _is_true(_kw(call, "shell"))
        and not _is_constant(arg)
    ):
        return _Hit(
            call,
            "python.command-injection.shell-true",
            "Shell command built from data",
            Severity.HIGH,
            "CWE-78",
            A03,
            "subprocess with shell=True and a dynamic command allows command injection; "
            "pass an argument list with shell=False.",
        )
    if name in {
        "os.system",
        "os.popen",
        "commands.getoutput",
        "os.popen2",
        "os.popen3",
    } and not _is_constant(arg):
        return _Hit(
            call,
            "python.command-injection.os-system",
            "Shell command built from data",
            Severity.HIGH,
            "CWE-78",
            A03,
            f"{name}() runs a shell; a dynamic command allows injection.",
        )
    return None


def _rule_sql_injection(call: ast.Call, name: str) -> _Hit | None:
    method = name.rsplit(".", 1)[-1]
    arg = _first_arg(call)
    if method in SQL_SINKS and arg is not None and _is_dynamic_string(arg):
        return _Hit(
            call,
            "python.sql-injection.string-built-query",
            "SQL query built with string formatting",
            Severity.HIGH,
            "CWE-89",
            A03,
            f"{method}() receives a query assembled from variables; use bound parameters "
            "(e.g. text('... WHERE id = :id') with params).",
        )
    return None


def _rule_tls(call: ast.Call, name: str) -> _Hit | None:
    root = name.split(".")[0]
    if root in {"requests", "httpx", "aiohttp", "urllib3"} and _is_false(
        _kw(call, "verify")
    ):
        return _Hit(
            call,
            "python.tls.verify-disabled",
            "TLS certificate verification disabled",
            Severity.MEDIUM,
            "CWE-295",
            A02,
            "verify=False allows man-in-the-middle attacks.",
        )
    if name in {"ssl._create_unverified_context"}:
        return _Hit(
            call,
            "python.tls.verify-disabled",
            "Unverified SSL context",
            Severity.MEDIUM,
            "CWE-295",
            A02,
            "Unverified SSL context disables certificate checks.",
        )
    return None


def _rule_weak_hash(call: ast.Call, name: str) -> _Hit | None:
    if name in {"hashlib.md5", "hashlib.sha1"} and not _is_false(
        _kw(call, "usedforsecurity")
    ):
        return _Hit(
            call,
            "python.crypto.weak-hash",
            "Weak hash algorithm",
            Severity.LOW,
            "CWE-327",
            A02,
            f"{name.split('.')[-1].upper()} is broken for security use (passwords, signatures). "
            "If it is only a checksum, pass usedforsecurity=False.",
            confidence="low",
        )
    if (
        name == "hashlib.new"
        and isinstance(_first_arg(call), ast.Constant)
        and str(call.args[0].value).lower() in {"md5", "sha1"}
    ):
        return _Hit(
            call,
            "python.crypto.weak-hash",
            "Weak hash algorithm",
            Severity.LOW,
            "CWE-327",
            A02,
            "MD5/SHA1 are broken for security use.",
            confidence="low",
        )
    return None


def _rule_jwt(call: ast.Call, name: str) -> _Hit | None:
    if not name.startswith(("jwt.", "jose.jwt.")) or not name.endswith("decode"):
        return None
    options = _kw(call, "options")
    if isinstance(options, ast.Dict):
        for k, v in zip(options.keys, options.values):
            if (
                isinstance(k, ast.Constant)
                and k.value == "verify_signature"
                and _is_false(v)
            ):
                return _Hit(
                    call,
                    "python.jwt.signature-not-verified",
                    "JWT signature not verified",
                    Severity.HIGH,
                    "CWE-347",
                    A07,
                    "Tokens are accepted without checking the signature.",
                )
    algs = _kw(call, "algorithms")
    if isinstance(algs, (ast.List, ast.Tuple)) and any(
        isinstance(e, ast.Constant) and str(e.value).lower() == "none"
        for e in algs.elts
    ):
        return _Hit(
            call,
            "python.jwt.alg-none",
            "JWT 'none' algorithm accepted",
            Severity.HIGH,
            "CWE-347",
            A07,
            "Accepting alg=none lets anyone forge tokens.",
        )
    return None


def _rule_debug(call: ast.Call, name: str) -> _Hit | None:
    if name.endswith(".run") and _is_true(_kw(call, "debug")):
        return _Hit(
            call,
            "python.config.debug-enabled",
            "Debug mode enabled",
            Severity.MEDIUM,
            "CWE-489",
            A05,
            "Debug mode exposes stack traces and (in Flask/Werkzeug) an interactive console.",
        )
    return None


def _rule_cors(call: ast.Call, name: str) -> _Hit | None:
    if not name.endswith("add_middleware") or not call.args:
        return None
    if not _dotted(call.args[0], {}).endswith("CORSMiddleware"):
        return None
    origins = _kw(call, "allow_origins")
    wildcard = isinstance(origins, (ast.List, ast.Tuple)) and any(
        isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts
    )
    if wildcard and _is_true(_kw(call, "allow_credentials")):
        return _Hit(
            call,
            "python.cors.wildcard-with-credentials",
            "CORS: any origin with credentials",
            Severity.MEDIUM,
            "CWE-942",
            A05,
            "allow_origins=['*'] together with allow_credentials=True lets any website make "
            "authenticated requests on behalf of a logged-in user. List the real frontend origins.",
        )
    return None


def _rule_tempfile(call: ast.Call, name: str) -> _Hit | None:
    if name == "tempfile.mktemp":
        return _Hit(
            call,
            "python.fs.insecure-temp",
            "Insecure temporary file",
            Severity.MEDIUM,
            "CWE-377",
            A01,
            "mktemp() is race-prone; use NamedTemporaryFile or mkstemp.",
        )
    return None


CALL_RULES: list[Callable[[ast.Call, str], _Hit | None]] = [
    _rule_eval,
    _rule_deserialization,
    _rule_command_injection,
    _rule_sql_injection,
    _rule_tls,
    _rule_weak_hash,
    _rule_jwt,
    _rule_debug,
    _rule_cors,
    _rule_tempfile,
]


def _assignment_hits(tree: ast.AST, aliases: dict[str, str]) -> list[_Hit]:
    hits: list[_Hit] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        targets = [t.id.lower() for t in node.targets if isinstance(t, ast.Name)]
        targets += [
            t.attr.lower() for t in node.targets if isinstance(t, ast.Attribute)
        ]
        # DEBUG = True at module level (Django settings and friends)
        if "debug" in targets and _is_true(node.value):
            hits.append(
                _Hit(
                    node,
                    "python.config.debug-enabled",
                    "Debug mode enabled",
                    Severity.LOW,
                    "CWE-489",
                    A05,
                    "DEBUG = True must not reach production.",
                    "low",
                )
            )
        # token = random.choice(...) — predictable secrets
        if any(any(s in t for s in SECRETISH_NAMES) for t in targets):
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Call) and _dotted(sub.func, aliases).startswith(
                    "random."
                ):
                    hits.append(
                        _Hit(
                            node,
                            "python.crypto.insecure-random",
                            "Predictable random value for a secret",
                            Severity.MEDIUM,
                            "CWE-338",
                            A02,
                            "The random module is not cryptographically secure; use secrets.token_urlsafe().",
                        )
                    )
                    break
    return hits


def scan_python(sf: SourceFile) -> list[Finding]:
    try:
        tree = ast.parse(sf.text, filename=sf.rel)
    except (SyntaxError, ValueError):
        return []
    aliases = _resolve_aliases(tree)
    lines = sf.lines
    hits: list[_Hit] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func, aliases)
            if not name:
                continue
            for rule in CALL_RULES:
                hit = rule(node, name)
                if hit:
                    hits.append(hit)
    hits.extend(_assignment_hits(tree, aliases))

    findings = []
    for h in hits:
        line_no = getattr(h.node, "lineno", 1)
        end_line = getattr(h.node, "end_lineno", None) or line_no
        text_lines = lines[line_no - 1 : end_line] if lines else []
        if any(is_suppressed(t) for t in text_lines):
            continue
        findings.append(
            Finding(
                rule_id=h.rule_id,
                title=h.title,
                severity=h.severity,
                cwe=h.cwe,
                file=sf.rel,
                line=line_no,
                end_line=end_line,
                message=h.message,
                snippet=clip(" ".join(t.strip() for t in text_lines[:3])),
                scanner="builtin-python",
                confidence=h.confidence,
                owasp=h.owasp,
            )
        )
    return findings
