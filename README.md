# robotframework-aiguard

**Deterministic-First AI Guardrails for Robot Framework** · **Apache-2.0** · **Zero-Egress**

`robotframework-aiguard` is a `libdoc`-ready Robot Framework library providing `<10ms` deterministic JSON schema contracts, PII redaction, SQL/prompt-injection policy checks, and semantic equivalence assertions with optional local `Ollama` fallback.

## 60-Second Quickstart

```bash
pip install robotframework-aiguard
robot examples/demo_guardrails.robot
```

## Keywords Included
1. `Assert JSON Schema Contract` — Validates JSON payloads against `required`, `type`, and `enum` constraints in `<10ms`.
2. `Redact Sensitive Data` — Masks emails, phone numbers, API keys, bearer tokens, SSN, PAN, and Aadhaar patterns.
3. `Assert Policy Compliance` — Blocks SQL mutations (`DROP TABLE`, `DELETE FROM`), prompt injections, and path traversal.
4. `Verify Semantic Equivalence` — Computes deterministic token-cosine similarity locally with optional Ollama escalation.

## Run Tests & Benchmarks

```bash
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_latency.py
```

## Trust & Governance
- [ARCHITECTURE.md](./ARCHITECTURE.md) — Mermaid flow & deterministic boundaries
- [SECURITY.md](./SECURITY.md) — Zero-Egress Guarantee
- [LICENSE](./LICENSE) — Apache License 2.0
