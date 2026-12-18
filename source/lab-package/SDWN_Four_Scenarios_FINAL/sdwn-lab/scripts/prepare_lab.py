#!/usr/bin/env python3
"""Provision disposable teaching-only SSH credentials on an isolated VM.

DO NOT run on a personal laptop or a network-connected production host.
The 'sdwnlab' password is intentionally public; it is not a real credential.
"""
import os
import pwd
import subprocess
from pathlib import Path

ROOT=Path('/opt/sdwn-lab')
STATE=ROOT/'state'
DATA=ROOT/'data'
PASSWORD='LabOnly!2026'  # Public classroom-only password.

def run(*argv, input=None):
    subprocess.run(argv, input=input, text=True, check=True)

def main():
    if os.geteuid()!=0:
        raise SystemExit('Run this helper with sudo on a disposable lab VM only.')
    for d in [STATE, DATA, Path('/var/log/sdwn-lab'), Path('/var/log/suricata-sdwn')]:
        d.mkdir(parents=True,exist_ok=True)
    key=STATE/'ssh_host_ed25519_key'
    if not key.exists():
        run('ssh-keygen','-q','-t','ed25519','-N','','-f',str(key))
    try:
        pwd.getpwnam('sdwnlab')
    except KeyError:
        run('useradd','--create-home','--shell','/bin/sh','sdwnlab')
    else:
        raise SystemExit('Refusing to modify an existing sdwnlab account. Use a fresh VM.')
    run('chpasswd', input=f'sdwnlab:{PASSWORD}\n')
    # 20 invalid trials, then one intentionally known password.
    candidates=DATA/'candidates.txt'
    candidates.write_text(''.join(f'Incorrect-Lab-{i:02d}\n' for i in range(1,21))+PASSWORD+'\n')
    candidates.chmod(0o600)
    print('READY: isolated demo account, lab SSH host key, and 21 test passwords.')
    print('PUBLIC DEMO PASSWORD:',PASSWORD)

if __name__ == '__main__':
    main()
