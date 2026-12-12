# Architecture — `robotframework-aiguard`

## System Flow

```mermaid
flowchart LR
    A[Robot Framework Test] --> B[AIGuard Keyword Library]
    B --> C[Deterministic Gate < 10ms<br/>Schema · PII Redact · Policy Rules]
    C --> D[Token / Cosine Similarity]
    D -->|Clear Pass/Fail| E[Return Assertion Result]
    D -->|Borderline Score| F[Optional Local Ollama Fallback]
    F --> E
```

## Deterministic vs. Probabilistic Boundaries
- **Deterministic first:** JSON schema validation, PII regex masking, and SQL/prompt-injection policy checks execute in `< 10ms` with zero model variance.
- **Bounded semantic fallback:** Only borderline semantic equivalence checks call local Ollama when configured.
