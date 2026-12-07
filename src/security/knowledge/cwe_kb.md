# NeuralForge Security Knowledge Base

Curated, condensed notes on the weaknesses the auditor detects. Each entry is
one retrieval unit (split on `##` headings). Sources: MITRE CWE and the OWASP
Top 10 (2021) and OWASP Cheat Sheet Series, summarised in our own words.
Every entry has the same fields so the triage model can compare like with like:
risk, how to confirm, typical false positives, fix.

## CWE-89: SQL Injection
OWASP: A03:2021 Injection
Risk: data from a request is concatenated into an SQL string, letting an attacker change the query: read other users' records, bypass login, drop tables.
Confirm: trace the variable inside the f-string / concatenation / format() back to its source. It is exploitable if any part can come from a request, a file, a message or another user.
False positive when: the interpolated value is checked against a fixed allow-list of identifiers (column or table names) before use, or is a module constant. Allow-listed identifiers are acceptable; values (WHERE x = ...) must still be bound parameters.
Fix (Python/SQLAlchemy): `text("SELECT * FROM t WHERE id = :id")` with `{"id": value}`; for dynamic column names map user input to `Column` objects from a dict.
Fix (Node.js): `pool.query("SELECT * FROM t WHERE id = $1", [id])`; never `$queryRawUnsafe` with user data in Prisma.

## CWE-943: NoSQL Injection (MongoDB operator injection)
OWASP: A03:2021 Injection
Risk: Express parses `{"password": {"$ne": null}}` from JSON or `password[$ne]=` from query strings into objects. Passing `req.body` or `req.query` directly to `find`/`findOne` lets the attacker inject operators and log in without a password or dump collections. `$where` runs JavaScript on the server.
Confirm: the query object, or one of its fields, comes from the request without being cast to a primitive.
False positive when: the request object was validated by a schema (zod, Joi, express-validator) that guarantees strings/numbers first.
Fix: build the filter from explicit fields cast to strings: `User.findOne({ email: String(req.body.email) })`; enable `mongoose.set('sanitizeFilter', true)` or use express-mongo-sanitize; never use `$where`.

## CWE-78: OS Command Injection
OWASP: A03:2021 Injection
Risk: a shell command built from data lets an attacker append `; rm -rf /` or `$(curl evil|sh)` and run arbitrary commands with the app's privileges.
Confirm: the command is passed to a shell (`shell=True`, `os.system`, Node `exec`) and contains any variable not fully controlled by the developer. In GitHub Actions, `${{ github.event.* }}` text is pasted into the script before the shell runs.
False positive when: every interpolated value is a constant or a strictly validated enum.
Fix (Python): `subprocess.run(["convert", path, out], shell=False, check=True)`.
Fix (Node.js): `execFile("convert", [path, out])` or `spawn` with an argument array.
Fix (GitHub Actions): put the value in `env:` and reference `"$TITLE"` in the script.

## CWE-95: Code Injection (eval)
OWASP: A03:2021 Injection
Risk: `eval`, `exec` or `new Function` on data executes attacker-chosen code inside the process — full compromise.
Confirm: the evaluated string is not a literal written by the developer.
False positive when: evaluating a hard-coded constant, or in a developer-only script that never receives external input (still a code smell).
Fix: parse data with `json.loads` / `JSON.parse` / `ast.literal_eval`; use a dispatch dict instead of building code.

## CWE-79: Cross-Site Scripting (XSS)
OWASP: A03:2021 Injection
Risk: user content rendered as HTML runs script in other users' browsers: session theft, actions as the victim. Stored XSS in a profile or comment reaches every viewer, including parents and staff.
Confirm: the HTML string contains data a user can influence (profile fields, messages, file names, URL parameters).
False positive when: the value is sanitized with DOMPurify (or equivalent) right before rendering, or is static markup.
Fix: React escapes by default — avoid `dangerouslySetInnerHTML`; use `textContent` instead of `innerHTML`; on the server return JSON or escape with a template engine; add a Content-Security-Policy.

## CWE-22: Path Traversal
OWASP: A01:2021 Broken Access Control
Risk: a file name from the request such as `../../.env` or `../uploads/other-child/report.pdf` reads or deletes files outside the intended folder.
Confirm: a request value reaches a file API (`sendFile`, `readFile`, `open`, `unlink`) or `path.join`.
False positive when: the value is an id looked up in the database and the real path comes from the database row, or `path.basename` plus a containment check is applied.
Fix: `const p = path.resolve(BASE, name); if (!p.startsWith(BASE + path.sep)) return 403;` — or store files under random ids and keep the mapping in the database; better still, use object storage with signed URLs.

## CWE-639: Insecure Direct Object Reference (IDOR)
OWASP: A01:2021 Broken Access Control
Risk: an endpoint like `GET /api/children/:id/documents` returns the record for any id without checking that it belongs to the logged-in parent or specialist. On platforms holding children's medical documents this is the single most damaging bug class.
Confirm: the handler loads by id from the URL and does not compare an owner/organisation field with the authenticated user.
False positive when: the query itself is scoped, e.g. `findOne({ _id: id, parentId: req.user.id })`.
Fix: scope every query by owner; centralise the check in middleware or a repository layer; add tests that user A cannot read user B's records.

## CWE-915: Mass Assignment
OWASP: A04:2021 Insecure Design
Risk: `new User(req.body)` or `Model.create(req.body)` saves every field the client sends, including `role`, `isAdmin`, `verified` or `ownerId`.
Confirm: the model has privileged fields and the body is not filtered.
False positive when: a schema validator strips unknown fields first, or the model has no sensitive fields (still fragile when the model grows).
Fix: pick allowed fields explicitly (`const { name, email } = req.body`) or use a DTO/validator with `stripUnknown`.

## CWE-798: Hard-coded Credentials
OWASP: A07:2021 Identification and Authentication Failures
Risk: passwords, API keys and tokens committed to git stay in history forever and are scraped by bots within minutes of a push to a public repository.
Confirm: the value is a real credential (not a placeholder) and the file is tracked by git. Values in `.env.example`, tests and local docker-compose for development are lower risk but teach a bad habit and are often reused in production.
False positive when: the value is an obvious placeholder, a public test key, or a local-only development password that is never used elsewhere.
Fix: rotate the credential first (assume it is leaked), then load from environment / a secret manager (Yandex Lockbox, Vault, GitHub Secrets); add a pre-commit secret scanner. A hard-coded fallback (`process.env.JWT_SECRET || "secret"`) is worse than no fallback — fail at startup instead.

## CWE-538: Sensitive File in Repository
OWASP: A05:2021 Security Misconfiguration
Risk: `.env`, key files and database dumps committed to the repository expose every credential and sometimes personal data.
Confirm: the file is tracked by git (not just present locally).
Fix: `git rm --cached .env`, add it to `.gitignore`, rotate all secrets in it, and purge history with git-filter-repo if the repository was ever shared.

## CWE-502: Unsafe Deserialization
OWASP: A08:2021 Software and Data Integrity Failures
Risk: `pickle.loads`, `yaml.load` and similar build arbitrary objects; a crafted payload executes code during loading.
Confirm: the bytes can come from a user, a network service, a cache or an uploaded file.
False positive when: loading a file the application itself wrote to a location no one else can modify (e.g. a local model cache) — still prefer safe formats.
Fix: `yaml.safe_load`, JSON, or signed payloads; for ML models prefer safetensors over pickle.

## CWE-942: Permissive CORS
OWASP: A05:2021 Security Misconfiguration
Risk: allowing any origin together with credentials (cookies, Authorization) lets any website make authenticated requests from a victim's browser and read the responses.
Confirm: credentials are enabled and the origin list is `*` or reflects the request Origin.
False positive when: the API is fully public and uses no cookies or browser-held credentials. Note that browsers refuse the literal `*` with credentials, but frameworks often reflect the Origin instead, which is exploitable.
Fix: list exact frontend origins from configuration (`allow_origins=[settings.FRONTEND_URL]`).

## CWE-347: Improper JWT Signature Verification
OWASP: A07:2021 Identification and Authentication Failures
Risk: decoding a JWT without verifying the signature, or accepting `alg: none`, lets anyone forge a token for any user, including admins.
Confirm: the decoded payload is used for authentication or authorisation decisions.
False positive when: decode is used only to read a non-sensitive claim after the token was already verified elsewhere.
Fix: `jwt.verify(token, secret, { algorithms: ["HS256"] })`; set expiry (`expiresIn`); keep the secret long and random.

## CWE-338: Weak Random for Security Values
OWASP: A02:2021 Cryptographic Failures
Risk: `Math.random` and Python's `random` are predictable; reset tokens, invite codes, OTPs and session ids generated with them can be guessed.
Confirm: the value protects access (token, code, password, salt).
False positive when: used for UI, sampling or shuffling with no security meaning.
Fix: Python `secrets.token_urlsafe(32)`, `secrets.randbelow`; Node `crypto.randomBytes(32).toString("hex")`, `crypto.randomUUID()`, `crypto.randomInt`.

## CWE-327: Broken or Weak Cryptography
OWASP: A02:2021 Cryptographic Failures
Risk: MD5 and SHA-1 are collision-broken; any fast hash is unsuitable for passwords because GPUs try billions per second.
Confirm: the hash protects passwords, signatures, tokens or integrity against an attacker.
False positive when: used as a non-security checksum or cache key (mark it with `usedforsecurity=False` in Python).
Fix: passwords → bcrypt/argon2id; integrity → SHA-256 + HMAC; signatures → Ed25519/ECDSA.

## CWE-295: Disabled TLS Certificate Validation
OWASP: A02:2021 Cryptographic Failures
Risk: `verify=False` / `rejectUnauthorized: false` accepts any certificate, so anyone on the network path can read and modify the traffic, including credentials and personal data.
Confirm: the setting applies to traffic leaving the machine.
False positive when: talking to localhost in tests.
Fix: install the proper CA bundle (`verify="/path/ca.pem"`, `ca:` option in Node) instead of disabling checks.

## CWE-601: Open Redirect
OWASP: A01:2021 Broken Access Control
Risk: `res.redirect(req.query.next)` lets phishing links use your trusted domain, e.g. a fake "re-login" page after the redirect.
Confirm: the target URL comes from the request.
False positive when: only relative paths are accepted or the host is checked against an allow-list.
Fix: accept only paths starting with `/` and not `//`, or map short names to fixed URLs.

## CWE-250: Execution with Unnecessary Privileges (containers)
OWASP: A05:2021 Security Misconfiguration
Risk: a container running as root, a privileged container or a mounted Docker socket turns an application bug into control of the host.
Confirm: the image has no non-root `USER`, or compose uses `privileged: true` / mounts `/var/run/docker.sock`.
False positive when: the container is a short-lived build step.
Fix: `RUN useradd -r app && chown -R app /app` then `USER app`; drop capabilities; avoid the Docker socket.

## CWE-668: Resource Exposed to the Wrong Sphere
OWASP: A05:2021 Security Misconfiguration
Risk: publishing database ports (5432, 27017, 6379) on all interfaces exposes the database to the internet when the host has a public IP; combined with default passwords this is a common breach path.
Confirm: the mapping is used on a server with a public interface.
False positive when: local development machine or CI service container.
Fix: bind to `127.0.0.1:5432:5432`, or remove the port mapping and connect over the internal Docker network; restrict with cloud security groups.

## CWE-489: Debug Mode in Production
OWASP: A05:2021 Security Misconfiguration
Risk: debug pages reveal stack traces, configuration and secrets; the Werkzeug debugger allows code execution.
Confirm: the setting is not gated by an environment variable that is off in production.
Fix: read debug from environment, default to off.

## CWE-532: Sensitive Data in Logs
OWASP: A09:2021 Security Logging and Monitoring Failures
Risk: tokens and passwords in logs leak to everyone with log access and to log aggregation services.
Fix: log user ids, not credentials; add a redaction filter to the logger.

## CWE-1004: Cookie without HttpOnly / Secure
OWASP: A05:2021 Security Misconfiguration
Risk: without `httpOnly` an XSS can steal the session cookie; without `secure` it is sent over plain HTTP.
Fix: `res.cookie("sid", v, { httpOnly: true, secure: true, sameSite: "lax" })`.

## CWE-494: Download of Code Without Integrity Check
OWASP: A08:2021 Software and Data Integrity Failures
Risk: `curl ... | sh` in a Dockerfile or CI runs whatever the remote server returns at build time.
Fix: download, verify a pinned checksum, then run; or install from a package manager.

## CWE-1357: Unpinned Dependencies / Base Images
OWASP: A08:2021 Software and Data Integrity Failures
Risk: `:latest` images and unpinned packages change silently; a compromised or broken release lands in production without review.
Fix: pin versions or digests and update them deliberately (Dependabot/Renovate).

## CWE-829: Untrusted Workflow Context (GitHub Actions)
OWASP: A08:2021 Software and Data Integrity Failures
Risk: `pull_request_target` runs with repository secrets for pull requests from forks; checking out and running the PR code there hands the secrets to the PR author.
Fix: use `pull_request` for building untrusted code; if `pull_request_target` is required, never check out the PR head.

## CWE-377: Insecure Temporary File
OWASP: A01:2021 Broken Access Control
Risk: predictable temp file names can be pre-created or symlinked by another local user.
Fix: `tempfile.NamedTemporaryFile()` / `mkstemp()`.

## CWE-434: Unrestricted File Upload
OWASP: A04:2021 Insecure Design
Risk: uploads (PDF/Word medical documents, avatars) without type, size and storage controls allow stored XSS (HTML/SVG served from your domain), malware distribution, disk exhaustion and, if stored under the web root, code execution.
Fix: check size and magic bytes, store outside the web root or in object storage under random names, serve with `Content-Disposition: attachment` and the right content type, scan with antivirus where possible.

## CWE-918: Server-Side Request Forgery (SSRF)
OWASP: A10:2021 Server-Side Request Forgery
Risk: fetching a user-supplied URL from the server lets an attacker reach internal services and cloud metadata endpoints (169.254.169.254) that hand out credentials.
Fix: allow-list hosts, resolve and block private address ranges, disable redirects, use a separate egress proxy.

## CWE-200: Exposure of Sensitive Information
OWASP: A01:2021 Broken Access Control
Risk: API responses that return whole database documents leak fields such as password hashes, diagnoses, addresses or other children's names.
Fix: return explicit response schemas (DTOs) and never the raw model; apply data minimisation for personal and health data.
