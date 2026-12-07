# Security AI benchmark

Deliberately vulnerable snippets and their **safe twins**. `expected.json` lists the CWEs each
file must produce; safe files must produce none. A scanner that flags both twins is noise.

The code here is intentionally insecure and is excluded from the repository's own audit via
`.nfsecignore`. Run: `python scripts/security_benchmark.py` (add `--triage` to measure the LLM).
