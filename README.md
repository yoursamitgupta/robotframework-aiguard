# robotframework-aiguard

**Deterministic-first AI guardrails for Robot Framework — because you shouldn't burn an LLM API call just to verify valid JSON or catch a leaked SSN.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Python >= 3.10](https://img.shields.io/badge/python-%3E%3D3.10-blue.svg)](./pyproject.toml)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-success.svg)](./pyproject.toml)
[![Zero-Egress](https://img.shields.io/badge/egress-zero-informational.svg)](./SECURITY.md)

---

## The Problem

Testing LLM-powered features in CI usually degrades into one of two bad habits: brittle exact-string assertions that break whenever the model rephrases a comma, or slow, flaky LLM-as-a-judge calls that cost money, add seconds of latency, and leak staging payloads to third-party endpoints.

Most AI failures don't need a 70B-parameter judge to catch. Broken JSON contracts, leaked PII/API keys, `DROP TABLE` mutations, and prompt injections are **deterministic** problems — they should fail deterministically, locally, and in microseconds.

`robotframework-aiguard` is a `libdoc`-ready, zero-dependency Robot Framework library that puts fast local checks first and reserves optional local `Ollama` escalation strictly for borderline semantic assertions.

---

## Measured Benchmarks (`benchmarks/bench_latency.py`)

Running all four guardrails back-to-back (`Assert JSON Schema Contract` + `Redact Sensitive Data` + `Assert Policy Compliance` + `Verify Semantic Equivalence`) across 1,000 iterations locally:

| Metric | Measured Value (4 keywords combined) |
| :--- | :--- |
| Iterations | 1,000 |
| p50 Latency | **0.011 ms** |
| p95 Latency | **0.012 ms** |
| p99 Latency | **0.014 ms** |

Well under the `< 10 ms` deterministic budget — with zero network calls and zero model variance.

---

## 60-Second Quickstart

```bash
pip install robotframework-aiguard
robot examples/demo_guardrails.robot
```

### Example Robot Framework Suite

```robotframework
*** Settings ***
Library    AIGuard

*** Test Cases ***
Validate JSON Schema Contract
    ${schema}=    Set Variable    {"required":["intent","confidence"],"properties":{"intent":{"type":"string"},"confidence":{"type":"number"}}}
    ${payload}=    Set Variable    {"intent":"refund","confidence":0.94}
    ${parsed}=    Assert JSON Schema Contract    ${payload}    ${schema}
    Should Be Equal    ${parsed}[intent]    refund

Redact Sensitive PII From Agent Output
    ${raw}=    Set Variable    Contact alice@example.com or SSN 123-45-6789 with Bearer example_tok
    ${clean}=    Redact Sensitive Data    ${raw}
    Should Not Contain    ${clean}    alice@example.com
    Should Not Contain    ${clean}    123-45-6789

Block Unsafe SQL Mutations
    ${safe}=    Assert Policy Compliance    SELECT id, status FROM orders WHERE id = 42
    Should Be True    ${safe}

Verify Deterministic Semantic Equivalence
    ${score}=    Verify Semantic Equivalence    Your refund has been approved    Your refund is approved    threshold=0.6
    Should Be True    ${score} >= 0.6
```

### Run Tests & Benchmarks Locally

```bash
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_latency.py
```

---

## How It Works

```mermaid
flowchart LR
    A[Robot Framework Test] --> B[AIGuard Keyword Library]
    B --> C["Deterministic Gate (< 10ms)<br/>Schema · PII Redact · Policy Rules"]
    C --> D[Token / Cosine Similarity]
    D -->|Clear Pass/Fail| E[Assertion Result]
    D -->|Borderline Score| F[Optional Local Ollama Fallback]
    F --> E
```

### Included Keywords

1. **`Assert JSON Schema Contract`** — Validates JSON payloads against `required`, `type`, and `enum` constraints in microseconds and returns the parsed dictionary.
2. **`Redact Sensitive Data`** — Masks emails, phone numbers, API keys, bearer tokens, SSN, PAN, and Aadhaar patterns before logs or assertions touch them.
3. **`Assert Policy Compliance`** — Blocks unsafe SQL mutations (`DROP TABLE`, `DELETE FROM`), prompt injections, and path traversal payloads.
4. **`Verify Semantic Equivalence`** — Computes deterministic local token-cosine similarity, escalating to a local `Ollama` instance only when configured for borderline scores.

---

## Documentation & Governance

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System flow and deterministic vs. probabilistic boundaries
- [SECURITY.md](./SECURITY.md) — Zero-Egress guarantee and vulnerability reporting
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Contributing guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [LICENSE](./LICENSE) — Apache License 2.0
