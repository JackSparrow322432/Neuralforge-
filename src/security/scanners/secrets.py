"""Hard-coded secret detection (CWE-798 / CWE-321 / CWE-538).

Three layers, from most to least precise:
1. Provider-specific token formats (GitHub, AWS, Stripe, Telegram, ...).
2. Connection strings with embedded passwords (MongoDB Atlas, Postgres, ...).
3. Generic ``password = "..."`` assignments, filtered by placeholder words and
   Shannon entropy so that ``password = "your_password_here"`` is not reported.

Secrets are always redacted in the output: a security report must never
become a second place where the credential leaks.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from src.security.findings import Finding, Severity
from src.security.scanners.base import SourceFile, clip, is_locale_file, is_suppressed

OWASP_A07 = "A07:2021 Identification and Authentication Failures"
OWASP_A05 = "A05:2021 Security Misconfiguration"


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    pattern: re.Pattern
    severity: Severity
    secret_group: int = 0


PROVIDER_RULES = [
    SecretRule(
        "secret.private-key",
        "Private key in source",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
        Severity.CRITICAL,
    ),
    SecretRule(
        "secret.github-token",
        "GitHub token",
        re.compile(
            r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"
        ),
        Severity.CRITICAL,
        1,
    ),
    SecretRule(
        "secret.aws-access-key",
        "AWS access key ID",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.stripe-live",
        "Stripe live secret key",
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"),
        Severity.CRITICAL,
        1,
    ),
    SecretRule(
        "secret.slack-token",
        "Slack token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.google-api-key",
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.telegram-bot-token",
        "Telegram bot token",
        re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.anthropic-key",
        "Anthropic API key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.openai-key",
        "OpenAI API key",
        re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})"),
        Severity.HIGH,
        1,
    ),
    SecretRule(
        "secret.jwt",
        "JSON Web Token",
        re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
        ),
        Severity.MEDIUM,
        1,
    ),
]

# scheme://user:password@host — group 2 is the password
CONNECTION_STRING = re.compile(
    r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mariadb|redis|rediss|amqps?|mssql)"
    r"://[^:\s/'\"@]+):([^@\s'\"]+)@"
)

SENSITIVE_NAME = r"[A-Za-z0-9_.-]*(?:secret|passw(?:or)?d|pwd|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key)[A-Za-z0-9_]*"

# password = "literal"   /   "apiKey": "literal"   /   secret: 'literal'
GENERIC_ASSIGNMENT = re.compile(
    rf"(?i)[\"']?\b({SENSITIVE_NAME})[\"']?\s*(?::=|=|:)\s*[\"']([^\"'\s]{{6,}})[\"']"
)
# KEY=value / KEY: value without quotes (.env, docker-compose, Dockerfile ENV)
UNQUOTED_CONFIG = re.compile(
    rf"(?i)^\s*(?:-\s*)?(?:ENV\s+|export\s+)?({SENSITIVE_NAME})\s*[:=]\s*([^\s#\"'$][^\s#]*)\s*(?:#.*)?$"
)
# process.env.JWT_SECRET || "fallback"   /   os.getenv("JWT_SECRET", "fallback")  nf-sec: ignore
FALLBACK_SECRET = re.compile(
    rf"(?i)(?:process\.env\.({SENSITIVE_NAME})\s*(?:\|\||\?\?)\s*[\"'`]([^\"'`]{{4,}})[\"'`]"
    rf"|(?:getenv|environ\.get)\(\s*[\"']({SENSITIVE_NAME})[\"']\s*,\s*[\"']([^\"']{{4,}})[\"'])"
)

PLACEHOLDER_WORDS = (
    "example",
    "your",
    "xxx",
    "placeholder",
    "dummy",
    "sample",
    "redacted",
    "<",
    ">",
    "${",
    "{{",
    "%(",
    "****",
    "...",
    "changeit-in-prod",
    "replace",
    "insert",
    "todo",
    "fixme",
    "none",
    "null",
    "undefined",
    "process.env",
    "os.environ",
    "getenv",
    "settings.",
)
WEAK_DEFAULTS = {
    "secret",
    "password",
    "changeme",
    "admin",
    "123456",
    "12345678",
    "qwerty",
    "default",
    "test",
    "pass",
    "root",
    "letmein",
    "supersecret",
    "mysecret",
    "secretkey",
    "jwtsecret",
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if lowered in WEAK_DEFAULTS:
        return False  # weak defaults are findings, not placeholders
    if any(word in lowered for word in PLACEHOLDER_WORDS):
        return True
    return bool(re.fullmatch(r"(.)\1{5,}", value))  # "aaaaaa", "000000"


# Names that contain "token"/"key" but hold public or descriptive values
NON_SECRET_NAME = re.compile(
    r"(?i)(?:address|url|uri|endpoint|label|name|id|type|field|placeholder|hint|message|"
    r"text|title|length|count|header|path|policy|regex|pattern|format|expires?|ttl|prefix)$"
)


def looks_like_reference(value: str) -> bool:
    """Names of variables/settings rather than literal secrets: "DB_PASSWORD", "auth.token"."""
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*|[a-z]+(?:[._][a-z]+)+", value))


def redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


# Long base64 runs: PEM bodies, encoded keys. Never worth showing in a report.
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def redact_all(text: str) -> str:
    """Redact every credential-looking value in ``text`` (used for snippets and LLM context)."""
    for rule in PROVIDER_RULES:
        text = rule.pattern.sub(lambda m: redact(m.group(0)), text)
    text = CONNECTION_STRING.sub(lambda m: f"{m.group(1)}:{redact(m.group(2))}@", text)
    return BASE64_BLOB.sub(lambda m: redact(m.group(0)), text)


def _finding(
    sf: SourceFile,
    line_no: int,
    line: str,
    secret: str,
    rule_id: str,
    title: str,
    severity: Severity,
    message: str,
    confidence: str,
    cwe: str = "CWE-798",
) -> Finding:
    if sf.is_example_or_test and severity.rank > Severity.LOW.rank:
        severity = Severity.LOW
        message += (
            " (in an example/test file — lowered severity, still check it is not real)"
        )
    if rule_id == "secret.private-key":
        # Key material may follow the header on the same line ("...KEY-----\nMIIC...").
        snippet = clip(line[: line.find("-----BEGIN")] + "[REDACTED PRIVATE KEY]")
    else:
        snippet = clip(redact_all(line.replace(secret, redact(secret))))
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        cwe=cwe,
        file=sf.rel,
        line=line_no,
        message=message,
        snippet=snippet,
        scanner="builtin-secrets",
        confidence=confidence,
        owasp=OWASP_A07,
    )


def scan_secrets(sf: SourceFile) -> list[Finding]:
    findings: list[Finding] = []

    if sf.language == "env" and not sf.is_example_or_test:
        findings.append(
            Finding(
                rule_id="secret.env-file-committed",
                title="Environment file in the repository",
                severity=Severity.MEDIUM,
                cwe="CWE-538",
                file=sf.rel,
                line=1,
                message=".env files usually hold real credentials and should be git-ignored; "
                "commit a .env.example with placeholders instead.",
                snippet=sf.path.name,
                scanner="builtin-secrets",
                confidence="high",
                owasp=OWASP_A05,
            )
        )

    # Test fixtures and translation files are full of fake passwords and the word
    # "password"; only provider-format tokens and connection strings count there.
    generic_allowed = not (sf.is_example_or_test or is_locale_file(sf.rel))

    for line_no, line in enumerate(sf.lines, start=1):
        if len(line) > 2000 or is_suppressed(line):
            continue
        hit_on_line = False

        for rule in PROVIDER_RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            secret = m.group(rule.secret_group)
            if looks_like_placeholder(secret):
                continue
            findings.append(
                _finding(
                    sf,
                    line_no,
                    line,
                    secret,
                    rule.rule_id,
                    rule.title,
                    rule.severity,
                    f"{rule.title} hard-coded in source.",
                    "high",
                )
            )
            hit_on_line = True

        m = CONNECTION_STRING.search(line)
        if m and not looks_like_placeholder(m.group(2)):
            findings.append(
                _finding(
                    sf,
                    line_no,
                    line,
                    m.group(2),
                    "secret.connection-string-password",
                    "Database connection string with embedded password",
                    Severity.HIGH,
                    "Connection string contains a literal password; load it from a secret store or env var.",
                    "high",
                )
            )
            hit_on_line = True

        if hit_on_line:
            continue

        m = FALLBACK_SECRET.search(line)
        if m:
            name = m.group(1) or m.group(3)
            value = m.group(2) or m.group(4)
            if not looks_like_placeholder(value) or value.lower() in WEAK_DEFAULTS:
                findings.append(
                    _finding(
                        sf,
                        line_no,
                        line,
                        value,
                        "secret.hardcoded-fallback",
                        "Hard-coded fallback for a secret",
                        Severity.HIGH,
                        f"If {name} is unset the app silently runs with a known secret. "
                        "Fail fast at startup instead of falling back.",
                        "high",
                    )
                )
                continue

        if not generic_allowed:
            continue
        for pattern, rule_id in (
            (GENERIC_ASSIGNMENT, "secret.generic-assignment"),
            (UNQUOTED_CONFIG, "secret.config-value"),
        ):
            if pattern is UNQUOTED_CONFIG and sf.language not in {
                "env",
                "config",
                "dockerfile",
            }:
                continue
            m = pattern.search(line)
            if not m:
                continue
            name, value = m.group(1), m.group(2)
            if (
                NON_SECRET_NAME.search(name)
                or not re.fullmatch(r"[\x21-\x7e]+", value)  # UI text, CJK labels
                or re.fullmatch(r"0x[0-9a-fA-F]{40}", value)  # public wallet address
                or looks_like_placeholder(value)
                or looks_like_reference(value)
                or value.lower() in {"true", "false"}
            ):
                continue
            weak = value.lower() in WEAK_DEFAULTS
            entropy = shannon_entropy(value)
            if not weak and entropy < 3.0:
                continue
            confidence = "medium" if weak or entropy >= 3.5 else "low"
            message = (
                f"'{name}' is assigned a weak, guessable value."
                if weak
                else f"'{name}' looks like a hard-coded credential (entropy {entropy:.1f})."
            )
            findings.append(
                _finding(
                    sf,
                    line_no,
                    line,
                    value,
                    rule_id,
                    "Hard-coded credential",
                    Severity.MEDIUM,
                    message,
                    confidence,
                )
            )
            break

    return findings
