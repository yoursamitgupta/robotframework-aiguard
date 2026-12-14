# Security Policy & Zero-Egress Guarantee

## Zero-Egress Guarantee
`robotframework-aiguard` runs **100% locally** inside your Robot Framework test runner:
- **Zero unauthorized network calls:** `Assert JSON Schema Contract`, `Redact Sensitive Data`, `Assert Policy Compliance`, and deterministic `Verify Semantic Equivalence` execute purely in-process.
- **Explicit local-first escalation:** Borderline semantic checks escalate to `Ollama` (`127.0.0.1:11434`) or an OpenAI-compatible endpoint **only** when `ollama_url` is explicitly provided.
- **PII protection:** Built-in redaction masks emails, phone numbers, API keys, bearer tokens, SSN, PAN, and Aadhaar numbers before logs are persisted.

## Reporting a Vulnerability
Report security issues privately to **32707843+yoursamitgupta@users.noreply.github.com** (48-hour acknowledgment SLA).
