#!/usr/bin/env python3
"""Read-only macOS ARP counters alongside a VM interoperability run."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

# struct arpstat in Apple's bsd/net/if_arp.h; all sixteen fields are uint32_t.
FIELDS=('txrequests','txreplies','txannounces','rxrequests','rxreplies','received',
        'txconflicts','invalidreqs','reqnobufs','dropped','purged','timeouts','dupips',
        'inuse','txurequests','held')


def counters(raw):
    if len(raw)!=64:raise ValueError(f'unsupported arpstat length: {len(raw)}')
    return dict(zip(FIELDS,struct.unpack('=16I',raw)))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--peer',default='192.168.64.2')
    parser.add_argument('--seconds',default=4000,type=float)
    args=parser.parse_args()
    if sys.platform!='darwin':parser.error('macOS ARP diagnostics only')
    start=time.monotonic();route=None;next_route=0
    with args.output.open('x') as stream:
        while time.monotonic()-start<args.seconds and not args.output.with_suffix('.stop').exists():
            raw=subprocess.check_output(['sysctl','-b','net.link.ether.inet.stats'])
            now=time.monotonic()
            if now>=next_route:
                route=subprocess.check_output(['route','-n','get',args.peer],text=True)
                next_route=now+5
            stream.write(json.dumps(dict(unix_s=time.time(),elapsed_s=now-start,arp=counters(raw),route=route))+'\n')
            stream.flush();time.sleep(.2)


if __name__=='__main__':main()
