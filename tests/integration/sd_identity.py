#!/usr/bin/env python3
"""Independent IPv6 SD Endpoint/reboot vectors; no multicast route required."""
import argparse,json,pathlib,signal,socket,struct,subprocess,tempfile,time
from ipc import recv
from lifecycle_health import connect
from network_smoke import ROOT,request
from sd_multicast import ipv6_test_network
from sd_conformance import entry,option,endpoint

def run(out, interface, address):
    out.mkdir(parents=True)
    sockets=[]
    for _ in range(4):
        s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.bind((address,0));s.settimeout(.2);sockets.append(s)
    control,other,logical,lease=sockets;sd=lease.getsockname()[1];lease.close()
    data=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);data.bind((address,0));data_port=data.getsockname()[1];data.close()
    config=f'''schema_version=1
[[domains]]
name="sd6"
interface="{interface}"
address="{address}"
[domains.discovery]
local_port={sd}
target="[ff02::4373]:{sd}"
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=60000
repetitions=0
[[services]]
domain="sd6"
service_id=4660
instance_id=1
major=1
udp_port={data_port}
ttl_seconds=60
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
    (out/'config.toml').write_text(config);wire=[];results=[];sequence=0
    def ep(kind,port):return option(kind,b'\0'+socket.inet_pton(socket.AF_INET6,address)+bytes([0,17])+struct.pack('!H',port))
    def emit(entries,opts=b'',source=control,session=None):
        nonlocal sequence
        sequence+=1
        body=b'\xc0\0\0\0'+struct.pack('!I',len(entries))+entries+struct.pack('!I',len(opts))+opts
        packet=struct.pack('!HHIHHBBBB',65535,33024,len(body)+8,0,sequence if session is None else session,1,1,2,0)+body
        source.sendto(packet,(address,sd));wire.append(dict(direction='sent',source=source.getsockname(),monotonic_ns=time.monotonic_ns(),hex=packet.hex()))
    def collect(s,seconds=.18):
        rows=[];end=time.monotonic()+seconds
        while time.monotonic()<end:
            s.settimeout(max(.001,end-time.monotonic()))
            try:b,peer=s.recvfrom(65536)
            except socket.timeout:break
            wire.append(dict(direction='received',peer=peer,monotonic_ns=time.monotonic_ns(),hex=b.hex()));rows.append(b)
        return rows
    def check(name,expected,actual):results.append(dict(case=name,expected=expected,actual=actual,passed=expected==actual))
    def kinds(rows):return [b[24] for b in rows if len(b)>=40 and b[:4]==b'\xff\xff\x81\0']
    with tempfile.TemporaryDirectory(prefix='sx-sd6-') as tmp,(out/'daemon.log').open('w') as log:
        daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',tmp+'/ipc'],stdout=log,stderr=log)
        app=None
        try:
            app=connect(tmp+'/ipc',daemon);session=request(app,None,1,{'Attach':dict(name='identity-provider',config=config)})['Attached']['session']
            key=dict(domain='sd6',service_id=4660,instance_id=1,major=1)
            handle=request(app,session,2,{'RegisterEvent':dict(service=key,event=32769)})['Handle']['handle'];request(app,session,3,{'Provide':dict(service=key)})
            for _ in range(30):
                emit(entry(0));rows=collect(control,.1)
                if 1 in kinds(rows):break
            else:raise AssertionError('IPv6 SD readiness')
            collect(control)
            sd6=ep(0x26,logical.getsockname()[1])
            emit(entry(0),sd6);check('IPv6-first-SD-endpoint-reply',[1],kinds(collect(logical)));check('IPv6-first-reply-not-actual-source',[],kinds(collect(control)))
            emit(entry(0),option(0x7e,b'\x80')+sd6);check('IPv6-nonfirst-ignored',[1],kinds(collect(control)));collect(logical)
            emit(entry(0),endpoint(logical.getsockname()[1],kind=0x24));check('IPv4-SD-over-IPv6-ignored',[1],kinds(collect(control)))
            emit(entry(0),sd6+ep(0x26,other.getsockname()[1]));check('IPv6-only-first-used',[1],kinds(collect(logical)));check('IPv6-second-not-used',[],kinds(collect(other)))
            emit(entry(6,count=1),sd6);r=collect(logical);check('IPv6-SD-reference-not-business-endpoint',[0],[int.from_bytes(b[33:36],'big') for b in r if b[24]==7])
            # Same logical SD identity, two actual UDP sources: preserve registration
            # with increasing session, cancel it on a reset in the logical relation.
            sub=entry(6,count=1,first=1)
            emit(sub,sd6+ep(6,control.getsockname()[1]),session=100);r=collect(logical)
            check('IPv6-business-subscribe-ACK',[3],[int.from_bytes(b[33:36],'big') for b in r if b[24]==7])
            collect(control)
            emit(entry(0),sd6,source=other,session=101);collect(logical)
            request(app,session,4,{'Publish':dict(handle=handle,payload=[42])})
            r=collect(control);check('IPv6-logical-identity-shared-across-sources',['2a'],[b[16:].hex() for b in r if b[:2]==b'\x12\x34'])
            emit(entry(0),sd6,source=other,session=1);collect(logical)
            request(app,session,5,{'Publish':dict(handle=handle,payload=[43])})
            r=collect(control);check('IPv6-logical-reboot-removes-registration',[],[b[16:].hex() for b in r if b[:2]==b'\x12\x34'])
            assert all(r['passed'] for r in results),[r for r in results if not r['passed']]
        finally:
            if app:app.close()
            for s in sockets:s.close()
            daemon.send_signal(signal.SIGINT);daemon.wait(timeout=8)
            (out/'wire.json').write_text(json.dumps(wire,indent=2)+'\n');(out/'results.json').write_text(json.dumps(results,indent=2)+'\n')
            assert daemon.returncode==0,daemon.returncode
    print(f'PASS {len(results)} independent IPv6 SD identity/reply/reboot cells')
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);args=p.parse_args()
    network=ipv6_test_network()
    if args.output:run(args.output.resolve(), *network)
    else:
        with tempfile.TemporaryDirectory(prefix='sx-identity-evidence-') as tmp:run(pathlib.Path(tmp)/'run', *network)
if __name__=='__main__':main()
