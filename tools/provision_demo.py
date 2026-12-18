#!/usr/bin/env python3
"""Generate 100 independent IoT sensor keys for provisioning demonstration."""

import json
import secrets
from pathlib import Path

KEY_FILE = Path("keys/provisioning_demo_100.json")
SENSOR_COUNT = 100

if KEY_FILE.exists():
    raise SystemExit(
        f"ERROR: {KEY_FILE} already exists. Refusing to overwrite keys."
    )

keys = {
    f"sensor_{i:03d}": secrets.token_hex(32)
    for i in range(1, SENSOR_COUNT + 1)
}

if len(keys) != SENSOR_COUNT:
    raise SystemExit("ERROR: incorrect number of devices")

if len(set(keys.values())) != SENSOR_COUNT:
    raise SystemExit("ERROR: duplicate keys detected")

KEY_FILE.write_text(
    json.dumps(keys, indent=2, sort_keys=True) + "\n",
    encoding="utf-8"
)
KEY_FILE.chmod(0o600)

print("PROVISIONING SUCCESS")
print(f"Devices provisioned: {len(keys)}")
print("Key size: 256 bits per device")
print(f"Unique keys: {len(set(keys.values()))}")
print("File permissions: 600")
print(f"Output: {KEY_FILE}")
