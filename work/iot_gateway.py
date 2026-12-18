#!/usr/bin/env python3
"""Authenticated UDP IoT telemetry gateway - RSS Capstone Option 3."""

import argparse
import json
import math
import signal
import socket
import time
from pathlib import Path

from auth_utils import load_keys, verify_hmac

RUNNING = True


def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False


def load_sequences(path):
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("sequence state must be a JSON object")
        return {str(k): int(v) for k, v in data.items()}
    except (OSError, ValueError, TypeError) as exc:
        raise SystemExit(f"Cannot load sequence state: {exc}")


def save_sequences(path, sequences):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(sequences, indent=2, sort_keys=True) + "\n",
        encoding="utf-8"
    )
    temporary.replace(path)


def write_record(log, record):
    log.write(json.dumps(record, sort_keys=True) + "\n")
    log.flush()


def main():
    parser = argparse.ArgumentParser(
        description="Authenticated classroom UDP telemetry gateway"
    )
    parser.add_argument("--bind", default="10.0.0.2")
    parser.add_argument("--port", type=int, default=56830)
    parser.add_argument(
        "--log",
        default="evidence/logs/iot-gateway.jsonl"
    )
    parser.add_argument(
        "--state",
        default="state/last_sequences.json"
    )
    parser.add_argument("--max-age", type=float, default=60.0)
    args = parser.parse_args()

    if not 0 < args.port < 65536:
        parser.error("invalid UDP port")
    if not 1 <= args.max_age <= 3600:
        parser.error("max-age must be between 1 and 3600 seconds")

    try:
        keys = load_keys()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Cannot load device keys: {exc}")

    log_path = Path(args.log)
    state_path = Path(args.state)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.parent.mkdir(parents=True, exist_ok=True)

    last_sequences = load_sequences(state_path)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    accepted = 0
    rejected = 0

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(log_path, "a", encoding="utf-8", buffering=1) as log:

        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((args.bind, args.port))
        sock.settimeout(1.0)

        print(
            f"GATEWAY READY on {args.bind}:{args.port}",
            flush=True
        )

        while RUNNING:
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            now = time.time()
            record = {
                "ts": round(now, 3),
                "src_ip": source[0]
            }

            try:
                payload = json.loads(data.decode("utf-8"))

                if not isinstance(payload, dict):
                    raise ValueError("invalid_json_object")

                device = payload.get("device")
                if not isinstance(device, str) or not device:
                    raise ValueError("invalid_device")

                record["device"] = device[:40]

                if device not in keys:
                    raise ValueError("unknown_device")

                seq = payload.get("seq")
                if type(seq) is not int or seq < 1:
                    raise ValueError("invalid_sequence")

                temp = payload.get("temp_c")
                if type(temp) not in (int, float):
                    raise ValueError("invalid_temperature")
                if not (-50 <= temp <= 150):
                    raise ValueError("temperature_out_of_range")

                sent_at = payload.get("sent_at")
                if type(sent_at) not in (int, float) or not math.isfinite(sent_at):
                    raise ValueError("invalid_timestamp")

                if not verify_hmac(payload, keys[device]):
                    raise ValueError("invalid_hmac")

                if abs(now - sent_at) > args.max_age:
                    raise ValueError("stale_timestamp")

                previous = last_sequences.get(device, 0)
                if seq <= previous:
                    raise ValueError("replayed_or_old_sequence")

                last_sequences[device] = seq
                save_sequences(state_path, last_sequences)

                accepted += 1
                record.update({
                    "status": "accepted",
                    "device": device,
                    "seq": seq,
                    "temp_c": temp,
                    "application_anomaly": bool(temp >= 70)
                })

            except json.JSONDecodeError:
                rejected += 1
                record.update({
                    "status": "rejected",
                    "reason": "invalid_json"
                })
            except UnicodeDecodeError:
                rejected += 1
                record.update({
                    "status": "rejected",
                    "reason": "invalid_encoding"
                })
            except ValueError as exc:
                rejected += 1
                record.update({
                    "status": "rejected",
                    "reason": str(exc)
                })
            except (KeyError, TypeError):
                rejected += 1
                record.update({
                    "status": "rejected",
                    "reason": "invalid_message_fields"
                })

            write_record(log, record)
            print(json.dumps(record, sort_keys=True), flush=True)

    print(
        f"GATEWAY STOPPED accepted={accepted} rejected={rejected}",
        flush=True
    )


if __name__ == "__main__":
    main()
