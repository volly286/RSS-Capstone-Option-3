#!/usr/bin/env python3
"""Repeatable UDP security test vectors for RSS Capstone Option 3."""

import json
import socket
import time
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from work.auth_utils import load_keys, calculate_hmac

ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = ROOT / "evidence/logs/iot-gateway.jsonl"
GATEWAY_STATE = ROOT / "state/last_sequences.json"
SENDER_STATE = ROOT / "state/sender_sequences.json"

HOST = "127.0.0.1"
PORT = 56830
TIMEOUT = 5


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_records():
    if not LOG_FILE.exists():
        return []
    return [
        json.loads(line)
        for line in LOG_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def send_and_wait(payload, expected_status, expected_reason=None):
    before = len(read_records())

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(json.dumps(payload).encode("utf-8"), (HOST, PORT))

    deadline = time.monotonic() + TIMEOUT

    while time.monotonic() < deadline:
        records = read_records()
        if len(records) > before:
            record = records[-1]
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("Gateway did not write a log record")

    passed = record.get("status") == expected_status

    if expected_reason is not None:
        passed = passed and record.get("reason") == expected_reason

    if not passed:
        raise AssertionError(
            f"Expected {expected_status}/{expected_reason}; "
            f"received {record}"
        )

    print(
        f"PASS: device={record.get('device')} "
        f"status={record.get('status')} "
        f"reason={record.get('reason')}"
    )
    return record


def signed_payload(device, seq, key, sent_at=None):
    payload = {
        "device": device,
        "seq": seq,
        "temp_c": 23.5,
        "sent_at": round(
            time.time() if sent_at is None else sent_at, 3
        )
    }
    payload["hmac"] = calculate_hmac(payload, key)
    return payload


def save_sender_state(device, seq):
    state = read_json(SENDER_STATE) if SENDER_STATE.exists() else {}
    state[device] = seq

    temporary = SENDER_STATE.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n",
        encoding="utf-8"
    )
    temporary.replace(SENDER_STATE)


def main():
    keys = load_keys()
    gateway_state = read_json(GATEWAY_STATE)

    seq_a = int(gateway_state.get("sensor_A", 0)) + 1
    seq_b = int(gateway_state.get("sensor_B", 0)) + 1

    print(f"Starting repeatable test vectors: A={seq_a}, B={seq_b}")

    # 1. Valid sensor A.
    send_and_wait(
        signed_payload("sensor_A", seq_a, keys["sensor_A"]),
        "accepted"
    )
    save_sender_state("sensor_A", seq_a)

    # 2. Valid sensor B.
    send_and_wait(
        signed_payload("sensor_B", seq_b, keys["sensor_B"]),
        "accepted"
    )
    save_sender_state("sensor_B", seq_b)

    # Use the next unused A sequence for all negative tests.
    invalid_seq = seq_a + 1

    # 3. Tampered reading.
    tampered = signed_payload("sensor_A", invalid_seq, keys["sensor_A"])
    tampered["temp_c"] = 85.0
    send_and_wait(tampered, "rejected", "invalid_hmac")

    # 4. Wrong key.
    wrong_key = signed_payload("sensor_A", invalid_seq, keys["sensor_B"])
    send_and_wait(wrong_key, "rejected", "invalid_hmac")

    # 5. Missing HMAC.
    missing = {
        "device": "sensor_A",
        "seq": invalid_seq,
        "temp_c": 23.5,
        "sent_at": round(time.time(), 3)
    }
    send_and_wait(missing, "rejected", "invalid_hmac")

    # 6. Replay the valid sequence just accepted.
    replay = signed_payload("sensor_A", seq_a, keys["sensor_A"])
    send_and_wait(replay, "rejected", "replayed_or_old_sequence")

    # 7. Stale timestamp, valid HMAC, unused sequence.
    stale = signed_payload(
        "sensor_A", invalid_seq, keys["sensor_A"], time.time() - 120
    )
    send_and_wait(stale, "rejected", "stale_timestamp")

    print()
    print("ALL 7 TEST VECTORS PASSED")


if __name__ == "__main__":
    main()
