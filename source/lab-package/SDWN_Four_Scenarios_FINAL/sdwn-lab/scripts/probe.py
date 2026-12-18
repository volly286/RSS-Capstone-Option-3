#!/usr/bin/env python3
# Probe TCP/22 every 2 s to measure the effect of MAC-scoped containment.
import argparse,csv,socket,time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--seconds',type=int,default=90)
p.add_argument('--target',default='10.0.0.2')
p.add_argument('--port',type=int,default=22)
p.add_argument('--out',required=True)
args=p.parse_args()
out=Path(args.out)
out.parent.mkdir(parents=True,exist_ok=True)
end=time.monotonic()+args.seconds
with out.open('w',newline='') as f:
    w=csv.writer(f)
    w.writerow(['timestamp','connected','error'])
    while time.monotonic()<end:
        try:
            with socket.create_connection((args.target,args.port),timeout=1.0):
                w.writerow([time.time(),1,''])
        except OSError as exc:
            w.writerow([time.time(),0,type(exc).__name__])
        f.flush()
        time.sleep(2)
