#!/usr/bin/env python3
"""Authenticated UDP IoT telemetry sender for RSS Capstone Option 3."""

import argparse
import json
import socket
import time
from pathlib import Path

from auth_utils import load_keys, calculate_hmac

STATE_FILE = Path(__file__).resolve().parent.parent / "state" / "sender_sequences.json"


def load_sequences():
    if not STATE_FILE.exists():
        return {}

    data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("sender sequence state must be a JSON object")

    return {str(k): int(v) for k, v in data.items()}


def save_sequences(sequences):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE_FILE.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(sequences, indent=2, sort_keys=True) + "\n",
        encoding="utf-8"
    )
    temporary.replace(STATE_FILE)


def main():
    parser = argparse.ArgumentParser(
        description="Authenticated IoT sensor traffic"
    )
    parser.add_argument("--device", required=True)
    parser.add_argument("--target", default="10.0.0.2")
    parser.add_argument("--port", type=int, default=56830)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--interval", type=float, default=0.4)
    parser.add_argument("--temp", type=float, default=23.0)
    args = parser.parse_args()

    if args.target not in ("10.0.0.2", "127.0.0.1"):
        parser.error("only the lab gateway 10.0.0.2 or local test 127.0.0.1 is allowed")

    if not 1 <= args.count <= 100 or not 0.01 <= args.interval <= 5:
        parser.error("count must be 1..100 and interval 0.01..5 seconds")

    if not 0 < args.port < 65536:
        parser.error("invalid UDP port")

    device = args.device[:40]

    try:
        keys = load_keys()
        key = keys[device]
        sequences = load_sequences()
    except KeyError:
        parser.error("device is not enrolled: no individual key found")
    except (OSError, ValueError, TypeError) as exc:
        parser.error(f"cannot load device configuration: {exc}")

    last_seq = sequences.get(device, 0)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _ in range(args.count):
            seq = last_seq + 1

            # Persist the sequence before transmission to prevent reuse.
            sequences[device] = seq
            save_sequences(sequences)
            last_seq = seq

            payload = {
                "device": device,
                "seq": seq,
                "temp_c": args.temp,
                "sent_at": round(time.time(), 3)
            }

            payload["hmac"] = calculate_hmac(payload, key)

            sock.sendto(
                json.dumps(payload, sort_keys=True).encode("utf-8"),
                (args.target, args.port)
            )

            time.sleep(args.interval)

    print(
        f"SENT {args.count} authenticated UDP packets from {device} "
        f"to {args.target}:{args.port}; last sequence={last_seq}",
        flush=True
    )


if __name__ == "__main__":
    main()
