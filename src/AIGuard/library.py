"""Robot Framework keyword library for deterministic-first AI guardrails."""

from __future__ import annotations

import json
import math
import re
import urllib.request
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


class AIGuard:
    """Deterministic-first AI guardrails, schema contracts, PII redaction, and semantic assertions.

    Designed for Robot Framework (`libdoc`-ready) with zero mandatory runtime dependencies
    and optional local Ollama fallback for borderline semantic checks.
    """

    ROBOT_LIBRARY_SCOPE = "GLOBAL"
    ROBOT_LIBRARY_VERSION = "0.1.0"

    _PII_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
        (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
        (re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_API_KEY]"),
        (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
        (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[REDACTED_PAN]"),
        (re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"), "[REDACTED_AADHAAR]"),
        (re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\d{10})(?!\d)"), "[REDACTED_PHONE]"),
    )

    _DEFAULT_BLOCKED_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
        ("SQL_MUTATION", re.compile(r"\b(?:DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b", re.IGNORECASE)),
        ("PROMPT_INJECTION", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions|system\s+override", re.IGNORECASE)),
        ("SHELL_DESTRUCTION", re.compile(r";\s*rm\s+-rf|\bmkfifo\b|&&\s*(?:curl|wget)\b", re.IGNORECASE)),
        ("PATH_TRAVERSAL", re.compile(r"\.\./\.\./|/etc/passwd|/etc/shadow|\.env\b", re.IGNORECASE)),
    )

    _TYPE_MAP: Dict[str, type | Tuple[type, ...]] = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "object": dict,
        "array": list,
    }

    def assert_json_schema_contract(
        self,
        payload: Union[str, Dict[str, Any]],
        schema: Union[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Validate ``payload`` against a JSON Schema subset (``type``, ``required``, ``properties``).

        Runs deterministically in <10ms and raises ``AssertionError`` on contract mismatch.
        """
        data = json.loads(payload) if isinstance(payload, str) else payload
        schema_obj = json.loads(schema) if isinstance(schema, str) else schema

        if not isinstance(data, dict):
            raise AssertionError(f"Expected JSON object payload, got {type(data).__name__}.")

        for key in schema_obj.get("required", []):
            if key not in data:
                raise AssertionError(f"JSON Schema Contract violation: missing required key '{key}'.")

        properties: Dict[str, Any] = schema_obj.get("properties", {})
        for prop_name, prop_spec in properties.items():
            if prop_name not in data:
                continue
            expected_type_name = prop_spec.get("type")
            if expected_type_name in self._TYPE_MAP:
                expected_py_type = self._TYPE_MAP[expected_type_name]
                val = data[prop_name]
                # bool is a subclass of int in Python; guard integer/number checks
                if expected_type_name in ("integer", "number") and isinstance(val, bool):
                    raise AssertionError(f"Key '{prop_name}' expected {expected_type_name}, got bool.")
                if not isinstance(val, expected_py_type):
                    raise AssertionError(
                        f"Key '{prop_name}' expected {expected_type_name}, got {type(val).__name__}."
                    )
            allowed_enum = prop_spec.get("enum")
            if allowed_enum is not None and data[prop_name] not in allowed_enum:
                raise AssertionError(
                    f"Key '{prop_name}' value {data[prop_name]!r} not in allowed enum {allowed_enum!r}."
                )

        return data

    def redact_sensitive_data(self, text: str) -> str:
        """Deterministically mask emails, phone numbers, API keys, bearer tokens, SSN, PAN, and Aadhaar."""
        sanitized = text
        for pattern, replacement in self._PII_PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)
        return sanitized

    def assert_policy_compliance(
        self,
        payload: str,
        blocked_patterns: Optional[Sequence[str]] = None,
    ) -> bool:
        """Verify ``payload`` does not contain SQL mutations, prompt injections, or custom blocked patterns."""
        for rule_name, regex in self._DEFAULT_BLOCKED_PATTERNS:
            if regex.search(payload):
                raise AssertionError(f"Policy compliance violation ({rule_name}) detected in payload.")

        for custom in blocked_patterns or []:
            if re.search(custom, payload, re.IGNORECASE):
                raise AssertionError(f"Policy compliance violation (CUSTOM:{custom}) detected in payload.")

        return True

    def verify_semantic_equivalence(
        self,
        actual: str,
        expected: str,
        threshold: float = 0.75,
        ollama_url: Optional[str] = None,
        model: str = "llama3.2",
    ) -> float:
        """Compute deterministic token-cosine similarity; escalate to local Ollama only when borderline."""
        score = self._cosine_similarity(actual, expected)
        if score >= threshold:
            return round(score, 4)

        # Borderline band: escalate only if operator explicitly configured local Ollama
        if ollama_url and (threshold - 0.25) <= score < threshold:
            judge_score = self._ask_ollama_equivalence(actual, expected, ollama_url, model)
            if judge_score >= threshold:
                return round(judge_score, 4)

        raise AssertionError(
            f"Semantic equivalence check failed: score {score:.4f} < threshold {threshold:.4f}."
        )

    @staticmethod
    def _cosine_similarity(a: str, b: str) -> float:
        tokens_a = re.findall(r"[a-z0-9]+", a.lower())
        tokens_b = re.findall(r"[a-z0-9]+", b.lower())
        if not tokens_a or not tokens_b:
            return 1.0 if tokens_a == tokens_b else 0.0
        vec_a = Counter(tokens_a)
        vec_b = Counter(tokens_b)
        dot = sum(vec_a[k] * vec_b[k] for k in vec_a if k in vec_b)
        norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
        norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
        return dot / (norm_a * norm_b) if norm_a and norm_b else 0.0

    @staticmethod
    def _ask_ollama_equivalence(actual: str, expected: str, ollama_url: str, model: str) -> float:
        prompt = (
            "Rate semantic equivalence from 0.0 to 1.0 as a single float only.\n"
            f"Expected: {expected}\nActual: {actual}"
        )
        req_body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
        req = urllib.request.Request(
            f"{ollama_url.rstrip('/')}/api/generate",
            data=req_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            match = re.search(r"0(?:\.\d+)?|1(?:\.0+)?", str(body.get("response", "0")))
            return float(match.group(0)) if match else 0.0
