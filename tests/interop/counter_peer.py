#!/usr/bin/env python3
"""Verify vSomeIP ACK/NACK Counter echo using independent SD bytes on the real NIC."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from run_vsomeip import Host, ROOT, peer_config
sys.path.insert(0,str(ROOT/'tests/tc8'))
from wire import entry, discovery, ipv4_option, decode


def run(args):
    remote=Host(args.remote_root,args.remote_ip,'enp0s1',args.ssh)
    work=Path(args.remote_root)/'runs'/args.output.name/'counter'
    remote.run(['mkdir','-p',str(work)])
    remote.run(['test','!','-e',str(work/'peer.pid')])
    remote.write(work/'config.json',json.dumps(peer_config(args.remote_ip,args.remote_ip,True)))
    rows=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as control, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as data, (args.output/'provider.log').open('wb') as log:
        control.bind((args.local_ip,30490));control.settimeout(.2)
        data.bind((args.local_ip,0))
        option=ipv4_option(args.local_ip,data.getsockname()[1])
        process=remote.start(['env','LD_LIBRARY_PATH='+args.remote_root+'/install/lib',
            'VSOMEIP_CONFIGURATION='+str(work/'config.json'),args.remote_root+'/peer-build/vsomeip_peer',
            'provider',str(work/'result.json'),str(work/'stop')],work/'peer.pid',log)
        session=0
        def send(counters,group=1,ttl=7):
            nonlocal session
            session+=1
            packet=discovery([entry(6,0x6a61,1,1,ttl,eventgroup=group,reserved=counter,count1=1) for counter in counters],
                              [option],session=session)
            control.sendto(packet,(args.remote_ip,30490))
            return packet
        def receive(counters,group=1,positive=True):
            expected=set(counters);actual=set();deadline=time.monotonic()+3
            while expected-actual and time.monotonic()<deadline:
                try:raw,source=control.recvfrom(65535)
                except socket.timeout:continue
                message=decode(raw)
                for value in message.entries:
                    if value['type']==7 and value['eventgroup']==group:
                        counter=value['reserved']&15
                        if (value['ttl']>0)!=positive:raise AssertionError(value)
                        actual.add(counter)
                        rows.append(dict(counter=counter,group=group,ttl=value['ttl'],hex=raw.hex(),source=source))
            if actual!=expected:raise AssertionError(dict(expected=sorted(expected),actual=sorted(actual)))
        try:
            time.sleep(.7)
            for counter in range(16):
                send([counter]);receive([counter]);send([counter],ttl=0)
            send([11],group=99);receive([11],group=99,positive=False)
            send([3,4]);receive([3,4]);send([3,4],ttl=0)
            remote.write(work/'stop','stop')
            if process.wait(timeout=10)!=0:raise AssertionError('provider exit')
        finally:
            if process.poll() is None:
                remote.stop(work/'peer.pid');process.wait(timeout=10)
    (args.output/'counter-results.json').write_text(json.dumps(rows,indent=2)+'\n')
    print('PASS: counters 0..15, NACK counter 11, and same-group counters 3/4 in one packet',flush=True)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--ssh',required=True);parser.add_argument('--remote-root',required=True)
    parser.add_argument('--local-ip',default='192.168.64.1');parser.add_argument('--remote-ip',default='192.168.64.2')
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args();args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    run(args)


if __name__=='__main__':main()
