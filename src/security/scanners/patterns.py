"""Line-based rules for JavaScript/TypeScript (Express, React, Mongoose),
Dockerfiles and CI/config files.

Regex rules are intentionally conservative: they look for a *source* of
untrusted data (``req.body``, ``req.query``, template interpolation) flowing
into a *sink* on the same line. Anything subtler is left to Semgrep/CodeQL —
and every hit still goes through LLM triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.security.findings import Finding, Severity
from src.security.scanners.base import SourceFile, clip, is_suppressed

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A04 = "A04:2021 Insecure Design"
A05 = "A05:2021 Security Misconfiguration"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"
A09 = "A09:2021 Security Logging and Monitoring Failures"

REQ = r"req(?:uest)?\.(?:body|query|params|headers|cookies)"


@dataclass(frozen=True)
class LineRule:
    rule_id: str
    title: str
    pattern: re.Pattern
    severity: Severity
    cwe: str
    owasp: str
    message: str
    confidence: str = "medium"
    unless: re.Pattern | None = None  # skip the line if this also matches


def _r(p: str) -> re.Pattern:
    return re.compile(p)


JS_RULES = [
    LineRule(
        "js.code-injection.eval",
        "Dynamic code execution",
        _r(r"(?<![\w.])eval\s*\(\s*(?![\"'][^\"'`]*[\"']\s*\))"),
        Severity.HIGH,
        "CWE-95",
        A03,
        "eval() on dynamic input executes attacker-controlled code.",
    ),
    LineRule(
        "js.code-injection.new-function",
        "Function constructor with dynamic code",
        _r(r"new\s+Function\s*\([^)]*[\w`$]"),
        Severity.MEDIUM,
        "CWE-95",
        A03,
        "new Function(...) is eval in disguise.",
    ),
    LineRule(
        "js.command-injection.exec",
        "Shell command built from data",
        _r(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+|[^,)]*" + REQ + ")"),
        Severity.HIGH,
        "CWE-78",
        A03,
        "child_process.exec runs a shell; use execFile/spawn with an argument array.",
    ),
    LineRule(
        "js.sql-injection.string-built-query",
        "SQL query built from strings",
        _r(
            r"\.(?:query|raw|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"
        ),
        Severity.HIGH,
        "CWE-89",
        A03,
        "Use parameterised queries ($1 / ? placeholders).",
    ),
    LineRule(
        "js.nosql-injection.request-in-query",
        "Request data used directly as a MongoDB query",
        _r(
            r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|"
            r"deleteMany|countDocuments|exists|aggregate)\s*\(\s*" + REQ + r"\b"
        ),
        Severity.HIGH,
        "CWE-943",
        A03,
        "Passing req.body/req.query straight into a Mongo query allows operator injection "
        '({"$ne": null}). Pick the fields explicitly and cast them to strings.',
    ),
    LineRule(
        "js.nosql-injection.where",
        "MongoDB $where with JavaScript",
        _r(r"[\"']?\$where[\"']?\s*:"),
        Severity.MEDIUM,
        "CWE-943",
        A03,
        "$where executes JavaScript on the database server; avoid it.",
    ),
    LineRule(
        "js.mass-assignment",
        "Mass assignment from request body",
        _r(
            r"(?:new\s+[A-Z]\w*\s*\(\s*req\.body\s*\)|\.(?:create|insertMany|update|findByIdAndUpdate|"
            r"findOneAndUpdate|updateOne)\s*\([^)]*,?\s*req\.body\s*[,)])"
        ),
        Severity.MEDIUM,
        "CWE-915",
        A04,
        "Saving req.body as-is lets a client set fields like role/isAdmin/ownerId. "
        "Whitelist the allowed fields.",
    ),
    LineRule(
        "js.path-traversal.fs",
        "File path from request data",
        _r(
            r"\b(?:sendFile|download|readFile|readFileSync|createReadStream|writeFile|writeFileSync|"
            r"unlink|unlinkSync|rm|rmSync)\s*\([^)]*" + REQ
        ),
        Severity.HIGH,
        "CWE-22",
        A01,
        "A user-supplied path can escape the intended folder (../../). Resolve it and check "
        "it stays inside the base directory.",
    ),
    LineRule(
        "js.path-traversal.join",
        "path.join with request data",
        _r(r"path\.(?:join|resolve)\s*\([^)]*" + REQ),
        Severity.MEDIUM,
        "CWE-22",
        A01,
        "path.join does not prevent ../ traversal; verify the resolved path.",
    ),
    LineRule(
        "js.open-redirect",
        "Redirect to a user-supplied URL",
        _r(r"\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?" + REQ),
        Severity.MEDIUM,
        "CWE-601",
        A01,
        "Validate redirect targets against an allow-list (phishing via your domain).",
    ),
    LineRule(
        "js.xss.inner-html",
        "Unescaped HTML assignment",
        _r(
            r"\.(?:innerHTML|outerHTML)\s*[+]?=(?!=)\s*(?=\S)(?![\"'][^\"'$]*[\"']\s*;?\s*$)"
        ),
        Severity.MEDIUM,
        "CWE-79",
        A03,
        "Assigning dynamic HTML enables XSS; use textContent or sanitize.",
        unless=_r(r"DOMPurify|sanitize"),
    ),
    LineRule(
        "js.xss.dangerously-set-inner-html",
        "React dangerouslySetInnerHTML",
        _r(r"dangerouslySetInnerHTML"),
        Severity.MEDIUM,
        "CWE-79",
        A03,
        "Make sure the HTML is sanitized (DOMPurify) before rendering.",
        unless=_r(r"DOMPurify|sanitize"),
    ),
    LineRule(
        "js.xss.document-write",
        "document.write with dynamic content",
        _r(r"document\.write(?:ln)?\s*\([^)]*[\w`$+]"),
        Severity.MEDIUM,
        "CWE-79",
        A03,
        "document.write with dynamic data enables XSS.",
    ),
    LineRule(
        "js.xss.response-from-request",
        "Request data echoed into the response",
        _r(r"res\.(?:send|write|end)\s*\([^)]*" + REQ),
        Severity.MEDIUM,
        "CWE-79",
        A03,
        "Reflecting request data into HTML enables XSS; escape it or return JSON.",
    ),
    LineRule(
        "js.jwt.decode-without-verify",
        "jwt.decode does not verify the signature",
        _r(r"\bjwt\.decode\s*\("),
        Severity.MEDIUM,
        "CWE-347",
        A07,
        "jsonwebtoken's decode() trusts any token; use jwt.verify() for authentication.",
        confidence="low",
    ),
    LineRule(
        "js.jwt.alg-none",
        "JWT 'none' algorithm accepted",
        _r(r"algorithms\s*:\s*\[[^\]]*[\"']none[\"']"),
        Severity.HIGH,
        "CWE-347",
        A07,
        "Accepting alg=none lets anyone forge tokens.",
    ),
    LineRule(
        "js.crypto.insecure-random",
        "Math.random used for a secret",
        _r(
            r"(?i)(?:token|secret|password|otp|nonce|salt|code|key|session)\w*\s*[:=][^;\n]*Math\.random"
        ),
        Severity.MEDIUM,
        "CWE-338",
        A02,
        "Math.random is predictable; use crypto.randomBytes / randomUUID.",
    ),
    LineRule(
        "js.crypto.weak-hash",
        "Weak hash algorithm",
        _r(r"createHash\s*\(\s*[\"'](?:md5|sha1)[\"']"),
        Severity.LOW,
        "CWE-327",
        A02,
        "MD5/SHA1 must not protect passwords or signatures; use bcrypt/argon2 or SHA-256+.",
        confidence="low",
    ),
    LineRule(
        "js.tls.reject-unauthorized",
        "TLS certificate verification disabled",
        _r(
            r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\]?\s*=\s*[\"']?0"
        ),
        Severity.HIGH,
        "CWE-295",
        A02,
        "Disabling certificate checks allows man-in-the-middle attacks.",
    ),
    LineRule(
        "js.cors.wildcard",
        "CORS allows any origin",
        _r(
            r"(?:origin\s*:\s*(?:[\"']\*[\"']|true)\b|Access-Control-Allow-Origin[\"']\s*,\s*[\"']\*)"
        ),
        Severity.LOW,
        "CWE-942",
        A05,
        "Any website can call this API; if cookies/credentials are used this is exploitable.",
        confidence="low",
    ),
    LineRule(
        "js.cookie.insecure",
        "Cookie without httpOnly/secure",
        _r(r"(?:httpOnly|secure)\s*:\s*false"),
        Severity.MEDIUM,
        "CWE-1004",
        A05,
        "Session cookies should be httpOnly and secure.",
    ),
    LineRule(
        "js.logging.sensitive",
        "Sensitive value written to logs",
        _r(
            r"console\.(?:log|info|debug)\s*\([^)]*\b(?:password|passwd|token|secret|authorization)\b"
        ),
        Severity.LOW,
        "CWE-532",
        A09,
        "Logs are widely readable; never log credentials or tokens.",
        confidence="low",
    ),
]

DOCKER_RULES = [
    LineRule(
        "docker.curl-pipe-shell",
        "Remote script piped into a shell",
        _r(r"(?:curl|wget)\s[^|]*\|\s*(?:ba|z)?sh\b"),
        Severity.MEDIUM,
        "CWE-494",
        A08,
        "Downloaded scripts run unverified; pin a checksum or use a package.",
    ),
    LineRule(
        "docker.latest-tag",
        "Unpinned base image",
        _r(r"(?i)^\s*FROM\s+[^\s:@]+(?::latest)?\s*(?:AS\s+\w+)?\s*$"),
        Severity.LOW,
        "CWE-1357",
        A08,
        "Pin the base image to a version or digest for reproducible, reviewable builds.",
        confidence="low",
    ),
]

CONFIG_RULES = [
    # GitHub Actions: untrusted event fields interpolated into a shell step
    LineRule(
        "gha.script-injection",
        "GitHub Actions script injection",
        _r(
            r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit)"
            r"\.[\w.]*(?:title|body|message|label|name|ref)|head_ref)[\w.]*\s*\}\}"
        ),
        Severity.HIGH,
        "CWE-78",
        A03,
        'Attacker-controlled text is pasted into the script. Pass it via env: and quote "$VAR".',
    ),
    LineRule(
        "gha.pull-request-target",
        "pull_request_target workflow",
        _r(r"^\s*(?:-\s*)?pull_request_target\s*:?\s*$"),
        Severity.MEDIUM,
        "CWE-829",
        A08,
        "pull_request_target runs with secrets on fork PRs; never check out and run PR code in it.",
        confidence="low",
    ),
    LineRule(
        "compose.privileged",
        "Privileged container",
        _r(r"^\s*privileged\s*:\s*true"),
        Severity.MEDIUM,
        "CWE-250",
        A05,
        "A privileged container can take over the host.",
    ),
    LineRule(
        "compose.docker-socket",
        "Docker socket mounted into a container",
        _r(r"/var/run/docker\.sock"),
        Severity.MEDIUM,
        "CWE-250",
        A05,
        "Access to the Docker socket is root on the host.",
    ),
    LineRule(
        "compose.db-port-public",
        "Database port published on all interfaces",
        _r(
            r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379|9200)\s*:\s*\d+[\"']?\s*$"
        ),
        Severity.LOW,
        "CWE-668",
        A05,
        "The database is reachable from outside the host; bind to 127.0.0.1 or drop the mapping.",
        confidence="low",
    ),
]


def _is_comment(line: str, language: str) -> bool:
    s = line.lstrip()
    if language == "js":
        return s.startswith(("//", "*", "/*"))
    return s.startswith("#")


def _apply(sf: SourceFile, rules: list[LineRule], scanner: str) -> list[Finding]:
    findings = []
    for line_no, line in enumerate(sf.lines, start=1):
        if len(line) > 2000 or _is_comment(line, sf.language) or is_suppressed(line):
            continue
        for rule in rules:
            if rule.pattern.search(line) and not (
                rule.unless and rule.unless.search(line)
            ):
                severity = rule.severity
                if sf.is_example_or_test and severity.rank > Severity.LOW.rank:
                    severity = Severity.LOW
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=severity,
                        cwe=rule.cwe,
                        file=sf.rel,
                        line=line_no,
                        message=rule.message,
                        snippet=clip(line),
                        scanner=scanner,
                        confidence=rule.confidence,
                        owasp=rule.owasp,
                    )
                )
    return findings


def scan_js(sf: SourceFile) -> list[Finding]:
    return _apply(sf, JS_RULES, "builtin-js")


def scan_dockerfile(sf: SourceFile) -> list[Finding]:
    findings = _apply(sf, DOCKER_RULES, "builtin-docker")
    users = [ln for ln in sf.lines if re.match(r"(?i)^\s*USER\s+", ln)]
    if not users or re.match(r"(?i)^\s*USER\s+(root|0)\b", users[-1]):
        findings.append(
            Finding(
                rule_id="docker.runs-as-root",
                title="Container runs as root",
                severity=Severity.LOW,
                cwe="CWE-250",
                file=sf.rel,
                line=1,
                owasp=A05,
                scanner="builtin-docker",
                confidence="medium",
                message="No non-root USER is set, so a compromise of the app is root inside the container.",
                snippet="(no USER directive)" if not users else clip(users[-1]),
            )
        )
    return findings


RUN_KEY = re.compile(r"^(\s*)(?:-\s*)?(?:run|script)\s*:\s*(.*)$")


def _script_lines(lines: list[str]) -> set[int]:
    """Line numbers (1-based) that are shell/JS executed by a CI step (``run:`` / ``script:``)."""
    inside: set[int] = set()
    block_indent: int | None = None
    for i, line in enumerate(lines, start=1):
        if block_indent is not None:
            indent = len(line) - len(line.lstrip())
            if not line.strip() or indent > block_indent:
                inside.add(i)
                continue
            block_indent = None
        m = RUN_KEY.match(line)
        if m:
            rest = m.group(2).strip()
            if rest in {"", "|", ">", "|-", ">-", "|+", ">+"}:
                block_indent = len(m.group(1))
            else:
                inside.add(i)
    return inside


def scan_config(sf: SourceFile) -> list[Finding]:
    if sf.path.suffix.lower() not in {".yml", ".yaml"}:
        return []
    findings = _apply(
        sf,
        [r for r in CONFIG_RULES if r.rule_id != "gha.script-injection"],
        "builtin-config",
    )
    # Interpolating ${{ github.event.* }} is only dangerous inside a script, not in env: or with:.
    script_lines = _script_lines(sf.lines)
    injection = [r for r in CONFIG_RULES if r.rule_id == "gha.script-injection"]
    findings += [
        f for f in _apply(sf, injection, "builtin-config") if f.line in script_lines
    ]
    return findings
