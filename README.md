# Radio Systems Security — Capstone Option 3

## Authenticated IoT Telemetry

**Student:** Marin Valentin-Gabriel  
**Project directory:** `~/rss-capstone-opt3`  
**Environment:** Ubuntu 24.04 under WSL2  
**Transport:** UDP  
**Message authentication:** HMAC-SHA256

This README is the project usage and reproduction guide. It maps the five required Option 3 assignment tasks to the implementation and evidence, then provides the commands needed to run the system and reproduce the tests and measurements.

---

## 1. Project objective

The project extends the Session 3 IoT telemetry sender and gateway with per-device message authentication and replay protection. The gateway is intended to accept telemetry only when it comes from an enrolled device, has not been modified, is sufficiently recent, and has a sequence number newer than the last accepted message from that device.

Each enrolled device has an individual secret key. The sender authenticates a canonical representation of the following fields:

- device identifier;
- sequence number;
- timestamp;
- sensor reading.

The message authentication code is HMAC-SHA256. The gateway verifies the tag using `hmac.compare_digest`, checks timestamp freshness and sequence monotonicity, and records accepted and rejected messages with their outcomes.

## 2. Environment and limitations

- Operating environment: Ubuntu 24.04 under WSL2.
- Python: 3.12.3.
- Transport used in the recorded tests: UDP.
- Gateway endpoint for local tests: `127.0.0.1:56830`.
- The live reproduction commands below use the local loopback interface.

**Measurement limitation:** the recorded benchmark values are local UDP loopback measurements. They are not measurements over a physical radio or wireless link. No physical radio hardware or external wireless network was used for these tests.

**Wazuh limitation:** Wazuh integration is a stretch goal in the assignment and was not implemented in this project. The project does not claim to generate Wazuh alerts.

## 3. Project structure

The main project directories are:

| Directory | Purpose |
|---|---|
| `source/` | Original Lab 3 source files, retained for comparison |
| `work/` | Modified sender, gateway and authentication utilities |
| `keys/` | Per-device secret keys and provisioning demonstration keys |
| `state/` | Persistent sender and gateway sequence state |
| `tests/` | Security test vectors and benchmark scripts |
| `tools/` | Key provisioning demonstration utility |
| `evidence/logs/` | Gateway logs and console evidence |
| `evidence/results/` | Test, provisioning and benchmark outputs |
| `evidence/diffs/` | Diffs between the original and modified files |

Main implementation files:

- `work/auth_utils.py` — canonical message representation and HMAC functions.
- `work/iot_sender.py` — authenticated telemetry sender.
- `work/iot_gateway.py` — message verification, replay protection and event logging.
- `tests/test_vectors.py` — required positive and negative security test vectors.
- `tests/test_nan_timestamp.py` — additional invalid NaN timestamp test.
- `tests/benchmark_udp.py` — UDP performance benchmark.
- `tools/provision_demo.py` — key provisioning demonstration utility.

Do not display or publish the contents of these secret-key files:

- `keys/device_keys.json`
- `keys/provisioning_demo_100.json`

The files may be listed to confirm their presence, but their contents must remain private.

## 4. Assignment requirements and implementation evidence

### Requirement 1 — Per-device keys and canonical HMAC-SHA256

**Assignment requirement:** Give each device its own key and add an HMAC-SHA256 tag over a canonical representation of every message containing the device, sequence number, timestamp and reading.

**Implementation and evidence:**

- `work/auth_utils.py` implements the canonical representation and HMAC generation/verification.
- `work/iot_sender.py` constructs and authenticates telemetry messages.
- `keys/device_keys.json` stores the device-to-key mapping. This file contains secrets and must not be published.
- Original Lab 3 files are retained under `source/`; modified copies are under `work/`.

The verification implementation uses `hmac.compare_digest` for constant-time tag comparison.

### Requirement 2 — Gateway verification, freshness, replay protection and rejection logging

**Assignment requirement:** Verify the authentication tag with a constant-time comparison, reject stale timestamps and repeated or older sequence numbers, and log every rejection with its reason.

**Implementation and evidence:**

- `work/iot_gateway.py` performs message validation and the accept/reject decision.
- `evidence/logs/iot-gateway.jsonl` contains gateway events.
- `state/` contains persistent sequence state.

Examples of rejection reasons include `invalid_hmac`, `stale_timestamp` and `replayed_or_old_sequence`.

### Requirement 3 — Test vectors and two valid sensors

**Assignment requirement:** Reject a modified reading, an incorrect key, a missing tag, a repeated message and a message older than the allowed time window. In the same run, show that valid messages from two sensors are accepted.

**Implementation and evidence:**

- `tests/test_vectors.py`
- `evidence/results/final-test-vectors.txt`
- `evidence/results/final-test-nan.txt` — an additional test for a non-finite NaN timestamp.

The live execution procedure in Section 6 sends telemetry from both `sensor_A` and `sensor_B` to the running gateway. The automated test output and the live two-sensor demonstration are separate evidence items.

### Requirement 4 — Authentication overhead measurements

**Assignment requirement:** Measure bytes per message, gateway verification time per message, and end-to-end latency, with and without authentication.

**Implementation and evidence:**

- `tests/benchmark_udp.py`
- `evidence/results/benchmark-udp.txt`
- The corresponding results table in the technical report PDF.

Recorded results:

| Measurement | Baseline UDP | Authenticated UDP |
|---|---:|---:|
| Mean payload size | 118.54 bytes | 194.51 bytes |
| Mean end-to-end latency | 203.900 µs | 255.041 µs |

Mean HMAC verification time: approximately **44.7 µs**.

These figures are from local UDP loopback tests and must not be described as physical wireless measurements.

### Requirement 5 — Provisioning for 100 devices and reboot behaviour

**Assignment requirement:** Explain how keys would be provisioned and stored for 100 sensors, explain what happens when a sensor reboots and its sequence counter restarts, and test the reboot case.

**Implementation and evidence:**

- `tools/provision_demo.py` — provisioning demonstration utility.
- `evidence/results/provisioning-100.txt` — recorded demonstration output for 100 keys.
- `state/sender_sequences.json` — persistent sender sequence state.
- `state/last_sequences.json` — persistent gateway sequence state.
- `evidence/results/final-test-vectors.txt` — replay/old-sequence test evidence.

The design assigns a unique key to each device and stores the sequence counter persistently on the sender. The gateway retains the last accepted sequence number for each device. A repeated or lower sequence number is rejected as a replay or old message, including after the sender restarts, provided the persistent state is retained.

For a production deployment, keys should be generated securely, delivered through a protected provisioning process, stored with restrictive access permissions, and rotated/revoked through a managed device-enrolment process. The demonstration key files in this repository are not production credentials.

### Stretch goal — Wazuh

Wazuh integration is not mandatory for Option 3. It was not implemented in this project and is not included in the claimed results.

---

## 5. Prepare the environment

Open two Ubuntu/WSL terminal windows.

In **Terminal 1**, enter the project directory:

```bash
cd ~/rss-capstone-opt3
pwd
```

Check the main implementation files:

```bash
ls -lh work/auth_utils.py work/iot_sender.py work/iot_gateway.py
```

Check that the device-key file exists without displaying its contents:

```bash
ls -lh keys/device_keys.json
```

Check the recorded evidence files:

```bash
ls -lh evidence/results/
```

In **Terminal 2**, enter the same project directory:

```bash
cd ~/rss-capstone-opt3
```

Run commands from the project root unless a step says otherwise. Run each command separately.

## 6. Run the gateway and send live telemetry

This procedure starts the gateway and sends authenticated UDP messages from two enrolled sensors. It demonstrates the sender and gateway operating together; it is not a physical wireless transmission.

### 6.1 Start the gateway — Terminal 1

```bash
cd ~/rss-capstone-opt3
python3 work/iot_gateway.py --bind 127.0.0.1 --port 56830 --log evidence/logs/demo-live.jsonl --state state/demo-live-sequences.json
```

Wait for the following startup message:

```text
GATEWAY READY on 127.0.0.1:56830
```

Leave the gateway running.

### 6.2 Send telemetry from `sensor_A` — Terminal 2

```bash
cd ~/rss-capstone-opt3
python3 work/iot_sender.py --device sensor_A --target 127.0.0.1 --port 56830 --count 3 --interval 0.5 --temp 23
```

### 6.3 Send telemetry from `sensor_B` — Terminal 2

```bash
python3 work/iot_sender.py --device sensor_B --target 127.0.0.1 --port 56830 --count 3 --interval 0.5 --temp 24
```

### 6.4 Optional anomalous application reading

The following command sends a high temperature reading to demonstrate the gateway's application-level anomaly field:

```bash
python3 work/iot_sender.py --device sensor_A --target 127.0.0.1 --port 56830 --count 1 --interval 0.5 --temp 85
```

The gateway output should show accepted messages for both sensors, increasing sequence numbers, and `application_anomaly: true` for the 85-degree reading.

### 6.5 Stop the gateway and inspect the live log

Return to Terminal 1 and press **Ctrl+C**. The gateway handles this interrupt and prints its shutdown summary.

Inspect the log created during this run:

```bash
tail -n 12 evidence/logs/demo-live.jsonl
```

Do not use a `gateway.pid` cleanup command. The current gateway implementation does not create `state/gateway.pid`.

## 7. Run the security tests

From the project root:

```bash
cd ~/rss-capstone-opt3
python3 tests/test_vectors.py
```

Run the additional NaN timestamp test:

```bash
python3 tests/test_nan_timestamp.py
```

Display the saved test outputs:

```bash
cat evidence/results/final-test-vectors.txt
cat evidence/results/final-test-nan.txt
```

Inspect the gateway event log:

```bash
tail -n 20 evidence/logs/iot-gateway.jsonl
```

The test vectors cover valid telemetry and rejection cases including a modified reading, an incorrect key, a missing authentication tag, a repeated or old sequence number, and a stale timestamp. The additional test checks rejection of a signed NaN timestamp as `invalid_timestamp`.

## 8. Inspect the provisioning and sequence-state evidence

Display the saved provisioning demonstration output:

```bash
cat evidence/results/provisioning-100.txt
```

Inspect the provisioning utility's command-line options without generating or replacing keys:

```bash
python3 tools/provision_demo.py --help
```

Check which state files are present:

```bash
ls -lh state/
```

Do not delete or reset the sender or gateway sequence-state files when reproducing the project. Do not display the contents of the secret-key files.

## 9. Run and inspect the UDP benchmark

Run the benchmark:

```bash
python3 tests/benchmark_udp.py
```

Display the recorded benchmark results:

```bash
cat evidence/results/benchmark-udp.txt
```

The reported measurements should identify payload bytes per message, HMAC verification time per message, and end-to-end latency. The saved figures listed in Section 4 are local UDP loopback measurements.

## 10. Inspect the implementation differences and evidence

The assignment requires modified copies and diffs against the original Lab 3 files. List the diff files:

```bash
ls -lh evidence/diffs/
```

List the evidence logs and result files:

```bash
ls -lh evidence/logs/
ls -lh evidence/results/
```

The technical report is:

```text
RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Report.pdf
```

Check that it exists:

```bash
ls -lh RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Report.pdf
```

Check the evidence archive:

```bash
ls -lh ~/RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Evidence.zip
```

Verify the ZIP archive:

```bash
unzip -t ~/RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Evidence.zip
```

Check that the report PDF is included in the archive:

```bash
unzip -l ~/RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Evidence.zip | grep RSS_Capstone_Opt3_Marin_Valentin-Gabriel_Report.pdf
```

If the report or evidence files are changed after the ZIP archive is created, regenerate the archive before submission. Do not assume that an older ZIP contains the latest report.

## 11. Operational notes and safe handling

- Run the gateway before starting the sender.
- Use two terminals for the live sender/gateway test.
- Run commands from `~/rss-capstone-opt3` so the relative file paths resolve correctly.
- Stop the gateway with **Ctrl+C** in the terminal where it is running.
- Preserve the sequence-state files when testing replay protection and reboot behaviour.
- Never print, upload or commit `keys/device_keys.json` or `keys/provisioning_demo_100.json`.
- Do not claim physical wireless measurements; the benchmark uses local UDP loopback.
- Do not claim Wazuh integration; it was not implemented.

## 12. Requirement-to-evidence checklist

- [ ] Individual device keys and HMAC-SHA256 over the canonical message.
- [ ] Constant-time HMAC verification using `hmac.compare_digest`.
- [ ] Stale timestamps rejected.
- [ ] Repeated and older sequence numbers rejected.
- [ ] Rejections logged with explicit reasons.
- [ ] Modified reading rejected.
- [ ] Incorrect key rejected.
- [ ] Missing authentication tag rejected.
- [ ] Repeated message rejected.
- [ ] Stale message rejected.
- [ ] Valid telemetry from two sensors accepted.
- [ ] Message size measured with and without authentication.
- [ ] HMAC verification time measured.
- [ ] End-to-end latency measured.
- [ ] Provisioning approach for 100 sensors documented and demonstration evidence included.
- [ ] Sender reboot/sequence persistence behaviour explained and tested.
- [ ] Diffs against the original Lab 3 files included.
- [ ] Test-vector output included.
- [ ] Gateway rejection log included.
- [ ] Overhead results included in the report.
- [ ] README contains the commands in execution order.
- [ ] Report PDF and Evidence ZIP checked.

---

**End of README.**
