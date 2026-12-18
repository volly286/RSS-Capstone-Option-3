#!/usr/bin/env bash
# Safe stand-in for a malicious post-login action. Never deploys ransomware.
# OpenSSH ForceCommand executes this after an authorized demo login.
set -eu
printf '%s classroom-marker login accepted\n' "$(date -Is)" >> /home/sdwnlab/sdwn-marker.log
printf 'LAB MARKER: authentication succeeded; no payload was executed.\n'
