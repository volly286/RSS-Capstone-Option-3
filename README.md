# RSS Capstone – Option 3: Authenticated IoT Telemetry

**Student:** Marin Valentin-Gabriel  
**Environment:** Ubuntu 24.04 / WSL2  
**Python:** 3.12.3  
**Transport:** UDP  
**Authentication:** HMAC-SHA256

## 1. Objective

Implement authenticated IoT telemetry for a simulated wireless sensor
environment using individual 256-bit secret keys.

The implementation is based on the original Lab 3 sender and gateway.
Original scripts are preserved under source/lab-package/.

## 2. Project structure

- source/ – original laboratory package and archive.
- work/ – modified sender, gateway and authentication utilities.
- keys/ – sensor keys and provisioning demonstration keys.
- state/ – persistent sender and gateway sequence counters.
- tests/ – security test vectors and benchmark scripts.
- tools/ – provisioning demonstration.
- evidence/logs/ – gateway logs and console output.
- evidence/results/ – test and benchmark results.
- evidence/diffs/ – differences from original scripts.

## 3. Security design

Each sensor has an individual 256-bit key. The sender authenticates
a canonical JSON message containing device ID, sequence number,
timestamp and temperature using HMAC-SHA256.

The gateway:
- verifies device enrolment;
- validates finite timestamps;
- verifies HMAC using constant-time comparison;
- rejects stale timestamps;
- rejects repeated or older sequence numbers;
- persists accepted sequence numbers;
- records accepted and rejected messages in JSON Lines format.

## 4. Security validation

Seven repeatable test vectors were executed:
- valid messages from two sensors;
- modified telemetry;
- wrong key;
- missing authentication tag;
- replayed sequence;
- stale timestamp.

All seven test vectors passed.

An additional signed NaN timestamp test passed with reason
invalid_timestamp.

## 5. Key provisioning

A demonstration generated 100 unique keys, each containing 256 bits
of random material. The generated file uses restrictive permissions.

This demonstrates key generation and uniqueness. It does not represent
a complete production provisioning or remote key-management system.

## 6. Sequence persistence and reboot

The sender persists its sequence counter before transmission.
The gateway persists the last accepted sequence for each sensor.

A sender restart resumes from persistent state. If sender state is
lost and the counter resets, the gateway rejects the old sequence.
Recovery requires restoring the sender state or controlled
re-enrolment.

## 7. Performance measurements

The UDP benchmark measured 500 messages in each mode.

| Metric | Baseline UDP | Authenticated UDP |
|---|---:|---:|
| Mean payload size | 118.54 bytes | 194.51 bytes |
| Mean end-to-end latency | 203.900 us | 255.041 us |
| Median end-to-end latency | 201.300 us | 249.100 us |

Mean HMAC verification time: 44,700.202 ns.

These are measurements from the local test environment.

## 8. Reproduction

Start the gateway from the project root using:

python3 work/iot_gateway.py --bind 127.0.0.1 --port 56830

Run the security tests:

python3 tests/test_vectors.py
python3 tests/test_nan_timestamp.py

Send telemetry:

python3 work/iot_sender.py --device sensor_A --target 127.0.0.1 --count 3

The gateway log is stored in evidence/logs/iot-gateway.jsonl.

## 9. Limitations

This is a classroom UDP demonstration. It does not implement a
production key-management infrastructure, secure remote key rotation,
or deployment to physical IoT devices.

The 100-key utility is a provisioning demonstration.

## 10. Source differences and evidence

Original scripts are preserved under source/lab-package/.
Changes are documented in evidence/diffs/.
Test scripts, logs and benchmark results are included in tests/
and evidence/.

## 11. Cleanup

Stop the gateway using its PID file:

kill -TERM "$(cat state/gateway.pid)"
