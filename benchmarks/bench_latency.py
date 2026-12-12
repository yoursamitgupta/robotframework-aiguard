import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from AIGuard import AIGuard  # noqa: E402


def main() -> None:
    guard = AIGuard()
    schema = {"required": ["intent", "confidence"], "properties": {"intent": {"type": "string"}, "confidence": {"type": "number"}}}
    payload = '{"intent":"refund","confidence":0.96}'
    pii_sample = "Customer alice@acme.com SSN 123-45-6789 Bearer secret_token_xyz"
    latencies_ms = []

    for _ in range(1000):
        t0 = time.perf_counter()
        guard.assert_json_schema_contract(payload, schema)
        guard.redact_sensitive_data(pii_sample)
        guard.assert_policy_compliance("SELECT id FROM orders WHERE id = 10")
        guard.verify_semantic_equivalence("Refund approved", "Refund is approved", threshold=0.6)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p50 = latencies_ms[int(len(latencies_ms) * 0.50)]
    p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
    p99 = latencies_ms[int(len(latencies_ms) * 0.99)]

    print("| Metric | Measured Value (4 keywords combined) |")
    print("| :--- | :--- |")
    print(f"| Iterations | {len(latencies_ms)} |")
    print(f"| p50 Latency | {p50:.3f} ms |")
    print(f"| p95 Latency | {p95:.3f} ms |")
    print(f"| p99 Latency | {p99:.3f} ms |")


if __name__ == "__main__":
    main()
