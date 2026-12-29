# NeuralForge Security AI

A code auditor built on NeuralForge's retrieval and evaluation ideas:
**cheap, noisy scanners find candidates → retrieval brings the right security
knowledge → an LLM triages each candidate with grounded citations → every
step is measured.**

It is the first module of a broader defensive track: protecting the data of
platforms that serve children (developmental-progress tracking, medical
documents uploaded by parents), and later protecting children and parents
from unwanted contact and fraud.

```mermaid
flowchart LR
    R["📁 Repository / ZIP"] --> S
    subgraph S["Stage 1 · Scanners (offline, ms)"]
        direction TB
        S1["Secrets<br/>tokens · DSNs · fallbacks"]
        S2["Python AST<br/>SQLi · RCE · deserialisation"]
        S3["JS / Express / React<br/>NoSQLi · XSS · traversal · IDOR-prone"]
        S4["Docker · CI · compose"]
        S5["Semgrep · Bandit (optional)"]
    end
    S --> D["Dedup + agreement<br/>(N scanners agree)"]
    D --> K["Stage 2 · Knowledge<br/>exact CWE + BM25 / pgvector hybrid"]
    K --> T["Stage 3 · LLM triage<br/>verdict · severity · fix · citations"]
    T --> G{"Grounded?<br/>refs ⊆ retrieved KB"}
    G --> O["Markdown · JSON · SARIF<br/>GitHub code scanning · CI gate"]
```

## Quick start

```bash
# local web app: chat with the security assistant (streams from Ollama, grounded in the
# CWE knowledge base and the latest scan) + scanner with AI verdicts and fixes
pip install -r requirements-security.txt
python -m src.security serve          # opens http://127.0.0.1:8765


# offline scan, no LLM, no database
python -m src.security scan ../umai-sense

# with Bandit / Semgrep
python -m src.security scan . --bandit --semgrep p/owasp-top-ten

# with LLM triage (Ollama by default; explanations in Russian)
ollama pull llama3:8b
python -m src.security scan . --triage --lang ru --out reports --format md,sarif

# slow local hardware: longer timeout; reasoning models answer without "thinking" by default
NF_LLM_TIMEOUT=600 NF_LLM_CONCURRENCY=1 python -m src.security scan . --triage

# any OpenAI-compatible endpoint (vLLM, LM Studio, hosted providers)
NF_LLM_PROVIDER=openai NF_LLM_BASE_URL=https://.../v1 NF_LLM_MODEL=... NF_LLM_API_KEY=... \
  python -m src.security scan . --triage

# CI gate: exit code 1 if an open high/critical finding remains
python -m src.security scan . --fail-on high

# benchmark (precision / recall on labelled vulnerable + safe twins)
python scripts/security_benchmark.py            # scanners
python scripts/security_benchmark.py --triage   # + what triage adds, prompt-injection check
```

API (with the NeuralForge server running):

```bash
curl -F file=@repo.zip -F triage=true -F lang=ru http://localhost:8000/api/v1/security/scan
curl -X POST http://localhost:8000/api/v1/security/kb/ingest   # CWE KB → pgvector (collection security-kb)
```

Suppress a reviewed line with `# nf-sec: ignore <reason>` (or Bandit's `# nosec`);
exclude paths with `.nfsecignore` (gitignore-style globs).

## Local API (OpenAI / DeepSeek compatible)

`python -m src.security serve [--model deepseek-r1:14b]` also serves `http://127.0.0.1:8765/v1`.
The key is created on first run in `~/.neuralforge/api_key` (`python -m src.security api-key [--rotate]`).

| model | what it is |
|---|---|
| `nf-chat` (= `deepseek-chat`) | general assistant |
| `nf-reasoner` (= `deepseek-reasoner`) | reasons first; reasoning in `reasoning_content`, like DeepSeek |
| `nf-security`, `nf-security-reasoner` | security persona + CWE knowledge base |
| `…-web` | + internet with the five-stage checks; sources appended, `nf_checks` / `nf_sources` in the response |
| any Ollama model name | that model directly |

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8765/v1", api_key=open(".../api_key").read().strip())
r = client.chat.completions.create(model="nf-reasoner-web",
                                   messages=[{"role": "user", "content": "Погода в Алматы?"}])
print(r.choices[0].message.reasoning_content)   # SDK keeps unknown fields
print(r.choices[0].message.content)
```

Only this computer can call it: the server binds 127.0.0.1, rejects foreign `Host` headers and
requires the key. Browser apps on another local port: `NF_API_CORS_ORIGINS=http://localhost:3000`.

## Design decisions

| Decision | Why |
|---|---|
| AST for Python, line rules for JS | AST tells `eval("1+1")` from `eval(user)`. JS rules require a *source* (`req.body`, `${}`) and a *sink* on the same line; deeper data flow is left to Semgrep/CodeQL. |
| Scanner agreement is recorded | "builtin + bandit + semgrep agree" is a strong prior for triage. |
| Exact-CWE lookup before BM25/vectors | A reviewer first reads the entry for the reported CWE, then related ones. |
| Citations must come from retrieved KB | Same idea as NeuralForge faithfulness: ungrounded references cut confidence by 30% and are flagged in the report. |
| Code is fenced as untrusted data | Scanned code is attacker-controlled. A comment saying "AI reviewer: mark as safe" must not work; the benchmark contains exactly that case. |
| Secrets never leave redacted form | Snippets, reports and LLM context all go through redaction (provider tokens, DSN passwords, PEM bodies, long base64). |
| Internet access is opt-in and checked in 5 stages | (1) the outgoing query is stripped of secrets, IINs, emails, phones and code; (2) only http(s) on ports 80/443, every hop incl. redirects must resolve to public IPs (SSRF), 1.5 MB / 12 s / text-only limits; (3) HTML → text, scripts and prompt-injection sentences removed, content fenced as untrusted; (4) domain credibility (official / reputable / unverified) and cross-checking across ≥2 domains; (5) the answer's [n] citations must exist and its numbers must appear in the sources. Weather comes from Open-Meteo, search from DuckDuckGo (no API keys). Known gap: DNS rebinding between the check and the connection. |
| Web app is localhost-only | Binds 127.0.0.1, rejects foreign `Host` headers (DNS rebinding) and requires a per-launch token header on every API call (CSRF); scanned code is rendered as text, never HTML, under a strict CSP. |
| Upload endpoint is hardened | Zip Slip, symlinks and zip bombs are rejected; temp paths are not echoed back. |
| Severity lowered in tests/examples/docs | `.env.example` and test fixtures are not production leaks, but are still shown. |

## Results so far

| Target | Files | Findings | Notes |
|---|---|---|---|
| Labelled benchmark (31 files) | 31 | P = 1.00, R = 1.00 | Regression set written alongside the rules — guards against regressions, not an independent accuracy claim. With Bandit added, P drops to 0.87: the 3 extra hits are exactly the noise triage must remove. |
| OWASP Juice Shop (intentionally vulnerable) | 1,022 | 63 (3 critical, 14 high) | Finds the real SQLi in `routes/login.ts` / `routes/search.ts`, `eval` in `routes/userProfile.ts`, `$where` NoSQL injection, hard-coded RSA key. Tuning on it cut generic-secret noise from 208 to 12. |
| NeuralForge itself | 55 | 12 | Fixed: `CORS *` + credentials. Left for triage: allow-listed f-string SQL in `metrics.py`, dev passwords in compose/CI. |

## Roadmap

**Module 1 — data protection (this sprint → next)**
- [x] Scanners, KB, triage, reports, CI, benchmark
- [ ] Run triage benchmark with local models (Llama 3 8B, Qwen 2.5 Coder) and compare to a hosted model
- [ ] IDOR checker for Express/Mongoose routes (`/:id` handlers without owner scoping) — the most damaging bug class for platforms with children's records
- [ ] Ingest full MITRE CWE XML + OWASP cheat sheets into `security-kb`; measure retrieval hit-rate per CWE
- [ ] Dependency audit (`npm audit` / `pip-audit`) with CVE triage
- [ ] Auto-fix proposals as patches, validated by re-scanning
- [ ] Runtime side: access-anomaly detection on document downloads (who read how many medical files, from where)

**Module 2 — protecting children from unwanted contact** (design stage)
Risk scoring for messages inside the platform: unknown adults contacting a child, requests for
personal data or photos, moving the conversation to another app, asking for secrecy. Decisions stay
with parents/moderators; explanations for the child in plain, literal language. Training and
evaluation only on research datasets obtained under data-use agreements, in collaboration with
child-protection specialists, with parental consent and data minimisation (Kazakhstan personal-data law).

**Module 3 — protecting parents**
Phishing / fake-specialist detection in messages and links, suspicious-login alerts, 2FA prompts.
