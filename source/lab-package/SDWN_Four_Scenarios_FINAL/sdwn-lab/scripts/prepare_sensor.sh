#!/usr/bin/env bash
# SDWN classroom: create the local Suricata config if it does not exist.
# RUN IN Ubuntu Terminal D: sudo bash /opt/sdwn-lab/scripts/prepare_sensor.sh
set -euo pipefail
LAB=/opt/sdwn-lab
SRC=/etc/suricata/suricata.yaml
DST="$LAB/config/suricata.yaml"
RULES="$LAB/config/suricata.rules"
if [ "$(id -u)" -ne 0 ]; then
    echo 'STOP: run with sudo.' >&2
    exit 1
fi
if [ ! -s "$SRC" ]; then
    echo "STOP: missing system Suricata YAML: $SRC" >&2
    exit 1
fi
if [ ! -s "$RULES" ]; then
    echo "STOP: missing classroom rules: $RULES" >&2
    exit 1
fi
mkdir -p "$LAB/config" /var/log/suricata-sdwn
if [ ! -e "$DST" ]; then
    cp "$SRC" "$DST"
    echo "CREATED: $DST"
else
    echo "KEPT existing config: $DST"
fi
if [ ! -s "$DST" ]; then
    echo "STOP: empty configuration: $DST" >&2
    exit 1
fi
printf 'READY: %s\nRULES: %s\nLOGDIR: /var/log/suricata-sdwn\n' "$DST" "$RULES"
