#!/usr/bin/env python3
"""Verify that the gateway rejects a signed NaN timestamp."""

import json
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from work.auth_utils import load_keys, calculate_hmac

LOG = ROOT / "evidence/logs/iot-gateway.jsonl"
BEFORE = len(LOG.read_text().splitlines()) if LOG.exists() else 0

payload = {
    "device": "sensor_A",
    "seq": 8,
    "temp_c": 23.5,
    "sent_at": float("nan")
}
payload["hmac"] = calculate_hmac(payload, load_keys()["sensor_A"])

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.sendto(json.dumps(payload).encode(), ("127.0.0.1", 56830))

deadline = time.monotonic() + 5
record = None

while time.monotonic() < deadline:
    lines = LOG.read_text().splitlines()
    if len(lines) > BEFORE:
        record = json.loads(lines[-1])
        break
    time.sleep(0.05)

if not record or record.get("reason") != "invalid_timestamp":
    raise SystemExit(f"FAIL: unexpected gateway result: {record}")

print("PASS: signed NaN timestamp rejected")
print("Reason:", record["reason"])
print("Device:", record.get("device"))
