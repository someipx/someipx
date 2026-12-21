#!/usr/bin/env python3
"""Independent SD multicast peer: daemon Offer, Subscribe ACK, Field initial, UDP-TP publish."""
import socket, struct, tempfile, pathlib, subprocess, os, time, signal
from network_smoke import ROOT, request, recv

def entry(kind, ttl=3, group=1, count=0):
    tail=struct.pack('!BBH',0,3,group) if kind in (6,7) else struct.pack('!I',0)
    return bytes([kind,0,0,count<<4])+struct.pack('!HHB',0x1234,1,1)+ttl.to_bytes(3,'big')+tail

def packet(entries, options=b'',session=1):
    payload=b'\xc0\0\0\0'+struct.pack('!I',len(entries))+entries+struct.pack('!I',len(options))+options
    return struct.pack('!HHIHHBBBB',0xffff,0x8100,len(payload)+8,0,session,1,1,2,0)+payload

def option(port):return struct.pack('!HBB4sBBH',9,4,0,socket.inet_aton('127.0.0.1'),0,17,port)

def reserve_udp():
    # Keep the lease until every test peer has bound. bind(0)-close followed by
    # another peer bind(0) can legitimately reuse the daemon's intended port.
    lease=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    lease.bind(('127.0.0.1',0))
    return lease,lease.getsockname()[1]

def main():
    group='239.255.43.11'
    control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);control.bind(('127.0.0.1',0));control.settimeout(3)
    data=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);data.bind(('127.0.0.1',0));data.settimeout(3)
    sdlease,sdport=reserve_udp();datalease,dataport=reserve_udp()
    assert len({sdport,dataport,control.getsockname()[1],data.getsockname()[1]})==4
    sdlease.close()  # The multicast peer takes over this port immediately.
    peer=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);peer.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);peer.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1);peer.bind((group,sdport))
    peer.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,socket.inet_aton(group)+socket.inet_aton('127.0.0.1'))
    peer.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('127.0.0.1'));peer.settimeout(3)
    config=f'''schema_version=1
[[domains]]
name="loopback"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={sdport}
target="{group}:{sdport}"
[domains.discovery.offer]
repetitions=0
repetition_base_ms=100
[[services]]
udp_port={dataport}
groups=[1]
domain="loopback"
service_id=4660
instance_id=1
major=1
[services.offer_timing]
cyclic_offer_ms=750
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="udp"
groups=[1]
[[services.fields]]
name="field"
notifier=32770
'''
    key={'domain':'loopback','service_id':4660,'instance_id':1,'major':1}
    with tempfile.TemporaryDirectory(prefix='someipx-sd-') as temp:
        path=str(pathlib.Path(temp)/'ipc.sock');log=open(pathlib.Path(temp)/'log','w+');p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',path],stdout=log,stderr=log)
        try:
            for _ in range(200):
                if os.path.exists(path):break
                assert p.poll() is None;time.sleep(.01)
            app=socket.socket(socket.AF_UNIX);app.settimeout(5);app.connect(path)
            datalease.close()
            session=request(app,None,1,{'Attach':{'name':'test-provider','config':config}})['Attached']['session']
            event=request(app,session,2,{'RegisterEvent':{'service':key,'event':32769}})['Handle']['handle']
            request(app,session,3,{'RegisterField':{'service':key,'field':1,'getter':None,'setter':None,'notifier':32770,'initial':[42]}})
            request(app,session,4,{'Provide':{'service':key}})
            while True:
                b,src=peer.recvfrom(2048)
                if len(b)>24 and b[24]==1:
                    assert src[1]==sdport and b[40:42]==b'\x00\x00';break
            # With repetitions=0 inherited from the domain, the next packet is
            # a cyclic Offer, not a repetition after the built-in 100 ms.
            first_offer = time.monotonic()
            second, source = peer.recvfrom(2048)
            assert second[24] == 1 and source == src and time.monotonic() - first_offer >= .45
            control.sendto(packet(entry(6,count=1),option(data.getsockname()[1])),('127.0.0.1',sdport))
            ack,_=control.recvfrom(2048);assert ack[24]==7 and ack[33:36]==b'\0\0\3' and ack[37]==3,ack.hex()
            initial,src=data.recvfrom(2048);assert src==('127.0.0.1',dataport) and initial[2:4]==b'\x80\x02' and initial[16:]==b'*'
            for seq,size in enumerate((0,1399,1400,1401,8192),5):
                payload=bytes(i%251 for i in range(size));request(app,session,seq,{'Publish':{'handle':event,'payload':list(payload)}})
                if size<=1400:
                    b,src=data.recvfrom(2048)
                    assert src[1]==dataport and b[14]==2 and b[2:4]==b'\x80\x01' and b[16:]==payload
                    assert len(b)==16+size
                    continue
                parts={};end=None
                while end is None or sum(map(len,parts.values()))!=end:
                    b,src=data.recvfrom(2048);assert src[1]==dataport and b[14]==0x22 and b[2:4]==b'\x80\x01' and len(b)<=1416
                    offset=struct.unpack('!I',b[16:20])[0];parts[offset&~15]=b[20:]
                    if offset&1:assert len(b)-20==1392
                    else:end=(offset&~15)+len(b)-20
                assert b''.join(parts[k] for k in sorted(parts))==payload
            control.sendto(packet(entry(6,ttl=0),session=2),('127.0.0.1',sdport));time.sleep(.1)
            request(app,session,10,{'Publish':{'handle':event,'payload':[7]}});data.settimeout(.2)
            try:data.recvfrom(2048);raise AssertionError('notification after unsubscribe')
            except socket.timeout:pass
            app.close()
        except Exception:
            log.flush();log.seek(0);print(log.read());raise
        finally:
            p.send_signal(signal.SIGINT);p.wait(timeout=5);peer.close();control.close();data.close();datalease.close()
    # Consumer daemon: independently encoded multicast Offer and notification before ACK.
    control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);control.bind(('127.0.0.1',0));control.settimeout(4)
    control.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('127.0.0.1'))
    data=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);data.bind(('127.0.0.1',0))
    sdlease,sdport=reserve_udp();datalease,localdata=reserve_udp()
    assert len({sdport,localdata,control.getsockname()[1],data.getsockname()[1]})==4
    config=config.replace(f'local_port={int(config.split("local_port=")[1].splitlines()[0])}', f'local_port={sdport}')
    import re
    config=re.sub(r'target="[^"]+"',f'target="{group}:{sdport}"',config)
    config=re.sub(r'udp_port=\d+',f'udp_port={localdata}',config)
    with tempfile.TemporaryDirectory(prefix='someipx-sd-consumer-') as temp:
        path=str(pathlib.Path(temp)/'ipc.sock');log=open(pathlib.Path(temp)/'log','w+');p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',path],stdout=log,stderr=log)
        try:
            for _ in range(200):
                if os.path.exists(path):break
                assert p.poll() is None;time.sleep(.01)
            app=socket.socket(socket.AF_UNIX);app.settimeout(5);app.connect(path)
            sdlease.close();datalease.close()
            session=request(app,None,1,{'Attach':{'name':'test-consumer','config':config}})['Attached']['session']
            request(app,session,2,{'Find':{'domain':'loopback','service_id':4660,'instance_id':None,'major':None,'minor':None}})
            time.sleep(.1)
            unknown=bytearray(entry(1,count=1));unknown[6:8]=b'\x00\x02'
            control.sendto(packet(bytes(unknown),option(data.getsockname()[1]),session=1),(group,sdport))
            deadline=time.monotonic()+5
            while True:
                assert time.monotonic()<deadline
                discovered=recv(app).get('Event',{}).get('Discovered',{})
                if discovered:
                    assert discovered['service']['instance_id']==2 and discovered['available'];break
            request(app,session,3,{'Use':{'service':key}})
            request(app,session,4,{'Subscribe':{'service':key,'events':[32769]}})
            time.sleep(.15)
            control.sendto(packet(entry(1,count=1),option(data.getsockname()[1]),session=2),(group,sdport))
            sub,peer=control.recvfrom(2048)
            assert sub[24]==6,sub.hex()
            assert sub[44:46]==b'\x00\x09' and sub[46]==4
            eventport=struct.unpack('!H',sub[54:56])[0]
            payload=b'initial-before-ack'
            notification=struct.pack('!HHIHHBBBB',0x1234,0x8001,len(payload)+8,0,1,1,1,2,0)+payload
            data.sendto(notification,('127.0.0.1',eventport))
            ack=bytearray(sub[24:40]);ack[0]=7;ack[3]=0
            control.sendto(packet(bytes(ack),session=3),peer)
            active=False
            while True:
                message=recv(app).get('Event',{})
                if message.get('Subscription',{}).get('state')=='Active':active=True
                if 'Notification' in message:
                    assert active and bytes(message['Notification']['payload'])==payload;break
            app.close()
        except Exception:
            log.flush();log.seek(0);print(log.read());raise
        finally:
            p.send_signal(signal.SIGINT);p.wait(timeout=5);control.close();data.close();sdlease.close();datalease.close()
    print('PASS multicast SD Offer / unicast Subscribe ACK / Field initial / automatic Event TP 0/1399/1400/1401/8192 / StopSubscribe / consumer discovery+ACK+notification')
if __name__=='__main__':main()
