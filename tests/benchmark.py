#!/usr/bin/env python3
"""Compare original and authenticated IoT telemetry overhead."""

import json
import statistics
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from work.auth_utils import load_keys, calculate_hmac, verify_hmac

N = 500
keys = load_keys()
key = keys["sensor_A"]

baseline_times = []
auth_times = []
verification_times = []
baseline_sizes = []
auth_sizes = []

for seq in range(1, N + 1):
    payload = {
        "device": "sensor_A",
        "seq": seq,
        "temp_c": 23.5,
        "sent_at": round(time.time(), 3)
    }

    # Baseline: original message without authentication.
    baseline_bytes = json.dumps(payload).encode("utf-8")
    baseline_sizes.append(len(baseline_bytes))

    start = time.perf_counter_ns()
    json.loads(baseline_bytes.decode("utf-8"))
    baseline_times.append(time.perf_counter_ns() - start)

    # Authenticated message.
    authenticated = dict(payload)
    authenticated["hmac"] = calculate_hmac(authenticated, key)
    auth_bytes = json.dumps(
        authenticated, sort_keys=True
    ).encode("utf-8")
    auth_sizes.append(len(auth_bytes))

    # Measure HMAC verification separately.
    start = time.perf_counter_ns()
    valid = verify_hmac(authenticated, key)
    verification_times.append(time.perf_counter_ns() - start)

    if not valid:
        raise RuntimeError(f"HMAC verification failed at sequence {seq}")

    # Measure parsing + HMAC verification.
    start = time.perf_counter_ns()
    decoded = json.loads(auth_bytes.decode("utf-8"))
    verify_hmac(decoded, key)
    auth_times.append(time.perf_counter_ns() - start)


def report(name, values, unit):
    print(
        f"{name}: mean={statistics.mean(values):.3f} {unit}, "
        f"median={statistics.median(values):.3f} {unit}"
    )


print(f"Messages measured: {N}")
print()
print("MESSAGE SIZE")
report("Baseline", baseline_sizes, "bytes")
report("Authenticated", auth_sizes, "bytes")
print(
    f"Added bytes: "
    f"{statistics.mean(auth_sizes) - statistics.mean(baseline_sizes):.2f}"
)
print()
print("PROCESSING TIME")
report("Baseline parse", baseline_times, "ns")
report("Authenticated parse + verify", auth_times, "ns")
report("HMAC verification only", verification_times, "ns")
print()
print("All authenticated messages verified successfully.")
