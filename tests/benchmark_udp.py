#!/usr/bin/env python3
"""UDP loopback benchmark: baseline versus HMAC-authenticated telemetry."""

import json
import socket
import statistics
import threading
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from work.auth_utils import load_keys, calculate_hmac, verify_hmac

COUNT = 500
HOST = "127.0.0.1"
PORT = 56839

keys = load_keys()
key = keys["sensor_A"]


def receiver(mode, results, ready):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, PORT))
        sock.settimeout(10)
        ready.set()

        for _ in range(COUNT):
            data, _ = sock.recvfrom(4096)
            received_ns = time.time_ns()

            payload = json.loads(data.decode("utf-8"))

            if mode == "authenticated":
                start = time.perf_counter_ns()
                valid = verify_hmac(payload, key)
                verify_ns = time.perf_counter_ns() - start

                if not valid:
                    raise RuntimeError("HMAC verification failed")

                results["verify"].append(verify_ns)

            latency_ns = received_ns - int(payload["bench_sent_ns"])
            results["latency"].append(latency_ns)
            results["bytes"].append(len(data))


def run(mode):
    results = {"latency": [], "verify": [], "bytes": []}
    ready = threading.Event()

    thread = threading.Thread(
        target=receiver,
        args=(mode, results, ready),
        daemon=True
    )
    thread.start()

    if not ready.wait(timeout=5):
        raise RuntimeError("UDP receiver did not start")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(1, COUNT + 1):
            sent_ns = time.time_ns()

            payload = {
                "device": "sensor_A",
                "seq": seq,
                "temp_c": 23.5,
                "sent_at": sent_ns / 1_000_000_000,
                "bench_sent_ns": sent_ns
            }

            if mode == "authenticated":
                payload["hmac"] = calculate_hmac(payload, key)

            sock.sendto(
                json.dumps(payload, sort_keys=True).encode("utf-8"),
                (HOST, PORT)
            )

            time.sleep(0.001)

    thread.join(timeout=15)

    if thread.is_alive():
        raise RuntimeError("UDP receiver did not finish")

    if len(results["latency"]) != COUNT:
        raise RuntimeError("Missing UDP measurements")

    return results


def show(name, results):
    latency_us = [x / 1000 for x in results["latency"]]

    print(f"\n{name}")
    print(f"Messages received: {len(latency_us)}")
    print(f"Mean payload size: {statistics.mean(results['bytes']):.2f} bytes")
    print(f"Mean end-to-end latency: {statistics.mean(latency_us):.3f} us")
    print(f"Median end-to-end latency: {statistics.median(latency_us):.3f} us")

    if results["verify"]:
        print(
            "Mean HMAC verification: "
            f"{statistics.mean(results['verify']):.3f} ns"
        )


if __name__ == "__main__":
    baseline = run("baseline")
    authenticated = run("authenticated")

    show("BASELINE UDP", baseline)
    show("AUTHENTICATED UDP", authenticated)
