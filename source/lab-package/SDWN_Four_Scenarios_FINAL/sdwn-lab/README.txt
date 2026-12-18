SDWN SECURITY LAB - FOUR-SCENARIO STUDENT PACKAGE (2026-11-03)

Use this project folder to complete the four laboratory scenarios in your
student guide. It contains the supplied scripts and configurations, including
the IoT exercises. You do not need a separate IoT updater.

SOURCE AND WORKING FOLDERS
- The commands below assume your extracted sdwn-lab folder is at
  $HOME/sdwn-lab. Place the complete folder there if you use these commands.
- If you use the Downloads path in the Word guide, follow its SRC and copy
  steps instead. Adjust SRC to match the folder on your own computer.
- Stop the previous simulation completely, then create the working copy.
  Run each command separately in Terminal D:
    sudo install -d -m 755 /opt/sdwn-lab
    sudo cp -a "$HOME/sdwn-lab/." /opt/sdwn-lab/
- Run the laboratory scripts from the working copy at /opt/sdwn-lab.

FIRST STEPS (Terminal D, one command at a time)
Follow the prerequisite setup in your Word guide before starting. Run the
following commands separately and check each result before continuing:
  sudo install -m 644 /opt/sdwn-lab/scripts/sdwn_learning.py /opt/pox/ext/sdwn_learning.py
  bash /opt/sdwn-lab/scripts/preflight.sh
  sudo bash /opt/sdwn-lab/scripts/prepare_sensor.sh
  sudo suricata -T -c /opt/sdwn-lab/config/suricata.yaml -S /opt/sdwn-lab/config/suricata.rules -l /var/log/suricata-sdwn

YOUR FOUR SCENARIOS
1. Check WLAN connectivity, run bounded reconnaissance against 10.0.0.2
   and inspect Suricata SID 1000002.
2. Use the demonstration SSH account only in an isolated, disposable VM.
   Compare SSH activity with Suricata SID 1000001 and, if configured,
   local Wazuh 4.x rule 100100.
3. Apply and remove a per-MAC OVS quarantine. The optional Wazuh
   automation remains UNVERIFIED and requires end-to-end validation.
4. Send UDP/JSON telemetry from two simulated Wi-Fi IoT sensors to the
   gateway. Generate bounded anomalous traffic, inspect Suricata
   SID 1000004 and optionally isolate the noisy sensor by MAC address.

SAFETY AND SCOPE
- Keep all test traffic within the isolated simulated 10.0.0.0/24 WLAN.
- Scenario 2 and the optional automation in Scenario 3 create a REAL host
  account with a KNOWN demonstration password. Complete these sections
  only in an isolated, disposable Ubuntu VM, not on your everyday computer.
- This project does not install Wazuh 4.x. Back up and test any Wazuh
  configuration changes; they are manual and depend on your version.
- Stop all laboratory applications before running sudo mn -c. Do not run
  this cleanup command while Mininet-WiFi is still running.
- No malware or ransomware is deployed. The IoT devices are software
  namespaces, not physical microcontrollers, CoAP devices or MQTT devices.

CHECK AND RECORD YOUR RESULTS
Scenario 1 was completed successfully in the course test environment.
You must still verify the results in your own lab setup. The Scenario 2
Wazuh integration, Scenario 3 automation and Scenario 4 full wireless IDS
test require end-to-end verification on your VM.

Follow the Word guide for terminal labels A/B/C/D, STOP gates, expected
results, evidence to submit and cleanup. Record what you actually observe.
Passing static code checks does not prove that the network, IDS alerts or
automated response work at runtime.
