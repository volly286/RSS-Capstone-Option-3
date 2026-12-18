#!/usr/bin/env bash
# Student preflight; makes NO changes to the host.
# Run in Terminal D after copying the complete project to /opt/sdwn-lab.
set -u
failed=0
check_file() { if [ -s "$1" ]; then printf 'OK   file  %s\n' "$1"; else printf 'MISS file  %s\n' "$1"; failed=1; fi; }
check_bin() { if command -v "$1" >/dev/null 2>&1; then printf 'OK   tool  %s\n' "$1"; else printf 'MISS tool  %s\n' "$1"; failed=1; fi; }
for f in /opt/sdwn-lab/topology.py /opt/sdwn-lab/scripts/sdwn_learning.py /opt/sdwn-lab/scripts/mirror.sh /opt/sdwn-lab/scripts/prepare_sensor.sh /opt/sdwn-lab/scripts/iot_gateway.py /opt/sdwn-lab/scripts/iot_sender.py /opt/sdwn-lab/config/suricata.rules; do check_file "$f"; done
for bin in ovs-vsctl ovs-ofctl suricata mn iw wmediumd hwsim_mgmt nmap hydra jq tcpdump nc python3; do check_bin "$bin"; done
if [ -x "$HOME/mininet-wifi-venv/bin/python" ]; then
  if PYTHONPATH=/opt/mininet-wifi "$HOME/mininet-wifi-venv/bin/python" -c 'from mn_wifi.net import Mininet_wifi' >/dev/null 2>&1; then
    echo 'OK   Python Mininet-WiFi import (PYTHONPATH set)'
  else
    echo 'MISS Python Mininet-WiFi import (check PYTHONPATH and venv)'
    failed=1
  fi
else
  echo 'MISS Python venv: $HOME/mininet-wifi-venv/bin/python'
  failed=1
fi
if [ "$failed" -ne 0 ]; then echo 'STOP: preflight failed; do not start the scenario.'; exit 1; fi
echo 'PREFLIGHT OK. This does NOT prove wireless associations, IDS alerts, or Wazuh response.'
