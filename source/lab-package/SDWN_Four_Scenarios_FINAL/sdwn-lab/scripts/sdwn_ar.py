#!/usr/bin/python3
# Wazuh 4.x stateful response: add quarantines sta1 by MAC; delete restores it.
# stdout belongs to Wazuh's JSON protocol. Diagnostics go to the log file.
#
# Use dl_src=<station MAC> to isolate one station in this topology.
# All stations share the AP's single radio port, so an in_port drop would
# disconnect every station's uplink, including the healthy sta3. Matching the
# source MAC drops only the quarantined station's frames.
import fcntl
import json
import re
import subprocess
import sys
import time
from pathlib import Path

# These are trusted classroom constants, never shell fragments from an alert.
STATE_DIR = Path('/var/ossec/queue/sdwn-lab')
LOG = Path('/var/ossec/logs/active-responses.log')
OFCTL = '/usr/bin/ovs-ofctl'
VSCTL = '/usr/bin/ovs-vsctl'
BRIDGE = 'ap1'
# The quarantined station's fixed identity. This is the attacker sta1.
STA_MAC = '00:00:00:00:00:01'
# The AP's single radio uplink. Used only for a topology sanity check, never
# as a drop match: dropping this port would cut every station's uplink.
WLAN_INTF = 'ap1-wlan1'
PRIORITY = 60000
HARD_TIMEOUT = 180
 
 
def read_message():
    # Wazuh sends one newline-terminated JSON object through standard input.
    line = sys.stdin.readline(65537)
    if not line.endswith('\n') or len(line) > 65536:
        raise ValueError('missing, oversized or unterminated message')
    return json.loads(line)
 
def validate(message):
    # Reject unknown protocol commands and events outside this exact lab policy.
    if message.get('version') != 1 or message.get('command') not in ('add', 'delete'):
        raise ValueError('unsupported Wazuh response protocol')
    alert = message['parameters']['alert']
    data = alert['data']
    # Only the specified SSH alert from sta1 to sta2 is a quarantine candidate.
    # Check the alert fields below to understand which events qualify. The
    # Suricata EVE field names (src_ip, dest_ip, dest_port, proto,
    # alert.signature_id) are passed through verbatim by Wazuh's JSON decoder.
    if (str(alert['rule']['id']) != '100100' or
    str(data['alert']['signature_id']) != '1000001' or
    data['src_ip'] != '10.0.0.1' or data['dest_ip'] != '10.0.0.2' or
    str(data['dest_port']) != '22' or data.get('proto') != 'TCP'):
        raise ValueError('event is outside the containment policy')
    # Keep the event ID as a lease: an old delete cannot release a newer block.
    lease = str(alert['id'])
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', lease):
        raise ValueError('invalid event identifier')
    return message['command'], lease
 
def check_keys():
    # Wazuh tracks this host key to avoid overlapping responses to one incident.
    # Keyed on the station, consistent with the per-MAC enforcement model.
    request = {'version': 1,
    'origin': {'name': 'sdwn_ar.py', 'module': 'active-response'},
    'command': 'check_keys',
    'parameters': {'keys': ['sdwn:' + STA_MAC]}}
    print(json.dumps(request), flush=True)
    answer = read_message().get('command')
    if answer not in ('continue', 'abort'):
        raise ValueError('unexpected check_keys answer')
    return answer
 
 
def run(args):
    # List arguments avoid shell expansion. Any OVS error becomes an exception.
    return subprocess.run(args, check=True, text=True, capture_output=True,
    timeout=5).stdout.strip().strip('"')
  
def verify_mapping():
    # Stop rather than block an unknown AP or a missing radio uplink.
    # The script checks the DPID and confirms that the radio port exists.
    # The drop policy uses the station MAC, not the port number.
    dpid = run([VSCTL, 'get', 'Bridge', BRIDGE, 'datapath_id'])
    port = run([VSCTL, 'get', 'Interface', WLAN_INTF, 'ofport'])
    if dpid != '0000000000000001' or not port.isdigit() or int(port) < 1:
        raise ValueError('topology does not match the trusted classroom mapping')

def change_flow(command, lease):
    # A private lock serializes simultaneous add/delete processes.
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = STATE_DIR/'sta1.json'
    with (STATE_DIR/'response.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = json.loads(state.read_text()) if state.exists() else None
        if command == 'delete' and (not old or old['lease'] != lease):
            return 'stale_or_missing_lease_ignored'
        verify_mapping()
        # MAC-based match: only frames whose Ethernet source is the quarantined
        # station are dropped. Other fields stay wildcarded, so in OpenFlow 1.0
        # this is NOT an exact-match entry and keeps its stated priority 60000,
        # beating the priority-1000 learning flows. sta3 (dl_src ...03) and
        # sta2 (...02) are unaffected and keep full connectivity.
        match = f'priority={PRIORITY},dl_src={STA_MAC}'
        if command == 'add':
            # All frames from the quarantined station are dropped at the AP.
            # The switch removes the flow after 180 s if normal recovery fails.
            flow = (f'cookie=0x5344574e01,{match},idle_timeout=0,'
            f'hard_timeout={HARD_TIMEOUT},actions=drop')
            run([OFCTL, '-O', 'OpenFlow10', 'add-flow', BRIDGE, flow])
            # Replace the small state file atomically after OVS accepts the command.
            tmp = STATE_DIR/'sta1.tmp'
            tmp.write_text(json.dumps({'lease': lease, 'time_ns': time.time_ns()}))
            tmp.replace(state)
            return 'drop_command_completed'
        # Strict deletion removes only this reserved priority and exact match.
        # It does not wipe the learning-switch table or other flows.
        run([OFCTL, '-O', 'OpenFlow10', '--strict', 'del-flows', BRIDGE, match])
        state.unlink()
        return 'release_command_completed' 

def execute(message, handshake=check_keys, change=change_flow):
    command, lease = validate(message)
    # Only add needs the duplicate-response handshake; delete uses the saved lease.
    if command == 'add' and handshake() == 'abort':
        return 'duplicate_aborted'
    return change(command, lease)

def record(event, **fields):
    # Save timestamps and outcomes, without passwords or raw untrusted input.
    entry = {'time_ns': time.time_ns(), 'component': 'sdwn_ar',
    'event': event, **fields}
    with LOG.open('a') as stream:
        stream.write(json.dumps(entry)+'\n')


def main():
    try:
        message = read_message()
        result = execute(message)
        record('completed', command=message['command'], result=result)
        return 0
    except Exception as exc:
        # A failed command must be visible. Do not report containment as successful.
        record('failed', error_type=type(exc).__name__)
        return 1
 
if __name__ == '__main__':
    sys.exit(main())
