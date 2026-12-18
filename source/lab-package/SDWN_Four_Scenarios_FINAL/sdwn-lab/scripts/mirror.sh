#!/usr/bin/env bash
# Set up a dedicated virtual cable for Suricata: OVS port -> sensor port.
# RUN ONLY after the ap1 bridge and ap1-wlan1 have started.
set -euo pipefail
BRIDGE=ap1
WLAN=ap1-wlan1
ovs-vsctl br-exists "$BRIDGE"
if ! ovs-vsctl list-ports "$BRIDGE" | grep -Fxq "$WLAN"; then
  echo "STOP: no $WLAN on $BRIDGE; check ovs-ofctl show first" >&2
  exit 1
fi
if ip link show mon-ovs >/dev/null 2>&1; then
  echo 'STOP: mon-ovs already exists. Do not add the mirror twice.' >&2
  exit 1
fi
# This pair simulates a dedicated cable to an IDS sensor.
ip link add mon-ovs type veth peer name mon-ids
ip link set mon-ovs up
ip link set mon-ids up promisc on
# The sensor port is the veth peer, not a Mininet station.
ovs-vsctl add-port "$BRIDGE" mon-ovs -- set Interface mon-ovs ofport_request=4
# Copy station traffic arriving at the shared WLAN ingress to mon-ovs.
ovs-vsctl -- --id=@src get Port "$WLAN" \
  -- --id=@dest get Port mon-ovs \
  -- --id=@mir create Mirror name=sdwn-monitor select-src-port=@src output-port=@dest \
  -- set Bridge "$BRIDGE" mirrors=@mir
ovs-vsctl list Mirror
