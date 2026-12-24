#!/usr/bin/env python3
"""Daemon consumer against independent UDP/TCP servers with reordered TP responses."""
from log_record import parse_record
import json, socket, struct, threading, pathlib, tempfile, subprocess, os, time, signal, select
from ipc import send
from network_smoke import ROOT, exact, request, recv, port
from discovery_smoke import packet
from sd_conformance import entry, endpoint
from sd_multicast import multicast_peer, sd_endpoint

def main():
    udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('127.0.0.1',0));udp.settimeout(.1)
    tcp=socket.socket();tcp.bind(('0.0.0.0',0));tcp.listen();tcp.settimeout(.1)
    stopped=threading.Event();failures=[]; observed=set();event_targets=set();tcp_targets=set();tcp_clients={};tcp_connections=[]
    tcp_address=os.environ.get("SOMEIPX_TEST_TCP_ADDRESS", "127.0.0.1")
    def notification(event,payload):
        return struct.pack("!HHIHHBBBB",4660,event,len(payload)+8,0,1,1,1,2,0)+payload
    def response(b):
        h=bytearray(b);h[14]=(h[14]&0x20)|0x80;return bytes(h)
    def serve_udp():
        assemblies={}
        while not stopped.is_set():
            try:b,peer=udp.recvfrom(65536)
            except socket.timeout:continue
            except OSError:return
            try:
                assert int.from_bytes(b[8:10],'big')>>8==0x12,'configured UDP Client ID prefix missing'
                kind=b[14];assert len(b)<=1416
                if kind==0:assert len(b)-16<=1400;observed.add(('plain',len(b)-16))
                else:
                    assert kind==0x20
                    word=struct.unpack('!I',b[16:20])[0]
                    if word&1:assert len(b)-20==1392
                    observed.add(('tp',))
                if kind==0:
                    if len(b)==16 and ('bad-reply',) not in observed:
                        observed.add(('bad-reply',))
                        udp.sendto(b'bad',peer)
                        wrong=bytearray(response(b));wrong[9]^=1
                        udp.sendto(wrong,peer)
                    udp.sendto(response(b),peer)
                else:
                    identity=(peer,b[8:12])
                    chunks,end=assemblies.get(identity,({},None))
                    offset=word&~15
                    chunks[offset]=b
                    if not word&1:end=offset+len(b)-20
                    if end is not None and sum(len(part)-20 for part in chunks.values())==end:
                        ordered=sorted(chunks)
                        # Last first, then even/odd offsets: true interior gaps,
                        # rather than only descending order already supported before.
                        order=[ordered[-1]]+ordered[:-1:2]+ordered[1:-1:2]
                        assert len(order)==len(chunks)
                        for start in order:udp.sendto(response(chunks[start]),peer)
                        assemblies.pop(identity,None)
                    else:assemblies[identity]=(chunks,end)
            except Exception as e:failures.append(str(e))
    def tcp_connection(s):
        pair = []
        with s:
            s.settimeout(2);write_lock=threading.Lock();tcp_clients[s]=write_lock;tcp_connections.append(s.getpeername())
            try:
                while not stopped.is_set():
                    if not select.select([s],[],[],.1)[0]:continue
                    h=exact(s,16);assert int.from_bytes(h[8:10],'big')>>8==0x12,'configured TCP Client ID prefix missing'
                    n=struct.unpack('!I',h[4:8])[0]-8;b=h+exact(s,n)
                    observed.add(('tcp-method-address',s.getsockname()[0]))
                    if b[16:] in (b'proxy-first', b'proxy-second'):
                        pair.append(response(b))
                        if len(pair) == 2:
                            # Reverse wire order and repeat one response before the next call.
                            with write_lock:
                                s.sendall(pair[1] + pair[0] + pair[1])
                            pair.clear()
                        continue
                    with write_lock:s.sendall(response(b))
            except (EOFError,OSError):pass
            finally:tcp_clients.pop(s,None)
    def serve_tcp():
        while not stopped.is_set():
            try:s,_=tcp.accept()
            except socket.timeout:continue
            except OSError:return
            threading.Thread(target=tcp_connection,args=(s,),daemon=True).start()
    def serve_notifications():
        while not stopped.wait(.03):
            for target in tuple(event_targets):
                try:udp.sendto(notification(32769,b'udp-event'),target)
                except OSError:
                    if not stopped.is_set():raise
            # Subscription and RR use the same TCP connection. The independent
            # peer sends notifications on the endpoint announced in Subscribe,
            # not on a second "event-only" connection inferred from idle reads.
            for client,write_lock in tuple(tcp_clients.items()):
                try:
                    if client.getpeername() in tcp_targets:
                        with write_lock:client.sendall(notification(32770,b'tcp-event'))
                        observed.add(('tcp-event-address',client.getsockname()[0]))
                except OSError:
                    if not stopped.is_set() and client.fileno()!=-1:raise
    threads=[threading.Thread(target=f,daemon=True) for f in (serve_udp,serve_tcp,serve_notifications)]
    for t in threads:t.start()
    config=f'''schema_version=1
[[domains]]
name="loopback"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
client_id_prefix={{value=18,bits=8}}
[[remote_services]]
address="127.0.0.1"
domain="loopback"
service_id=4660
instance_id=1
major=1
udp_port={udp.getsockname()[1]}
tcp_port={tcp.getsockname()[1]}
[[remote_services.methods]]
id=1
transport="udp"
[[remote_services.methods]]
id=2
transport="tcp"
'''
    with tempfile.TemporaryDirectory(prefix='someipx-remote-') as temp:
        path=str(pathlib.Path(temp)/'sdk.sock');cfg=pathlib.Path(temp)/'config.toml';cfg.write_text(config+f'\n[logging]\nfile = "{pathlib.Path(temp)/"device.log"}"\n')
        log=open(pathlib.Path(temp)/'log','w+');p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--socket',path,'--config',str(cfg)],stdout=log,stderr=log)
        try:
            for _ in range(200):
                if os.path.exists(path):break
                assert p.poll() is None;time.sleep(.01)
            s=socket.socket(socket.AF_UNIX);s.settimeout(6);s.connect(path)
            session=request(s,None,1,{'Attach':{'name':'consumer','config':config}})['Attached']['session']
            key={'domain':'loopback','service_id':4660,'instance_id':1,'major':1}
            request(s,session,2,{'Use':{'service':key}});time.sleep(.2);seq=3
            for method in (1,2):
                for size in (0,1399,1400,1401,8192,65536):
                    payload=bytes(i%251 for i in range(size))
                    result=request(s,session,seq,{'Call':{'service':key,'method':method,'payload':list(payload),'timeout_ms':3000,'fire_and_forget':False}});seq+=1
                    assert bytes(result['Response']['payload'])==payload
            # The proxy needs no success ACK. Each caller must still receive exactly
            # its own response, even when another call completes on the same stream.
            for expected in ({seq: b'proxy-first', seq + 1: b'proxy-second'},
                             {seq + 2: b'after-pair'}):
                for operation, payload in expected.items():
                    send(s, {'id': operation, 'session': session, 'command': {'Call': {
                        'service': key, 'method': 2, 'payload': list(payload),
                        'timeout_ms': 3000, 'fire_and_forget': False}}})
                while expected:
                    reply = recv(s)
                    if 'Result' not in reply:
                        continue
                    value = reply['Result']
                    assert value['id'] in expected, value
                    payload = expected.pop(value['id'])
                    assert bytes(value['result']['Ok']['Response']['payload']) == payload
            s.close();assert not failures,failures
            assert {('plain',1399),('plain',1400),('tp',)}<=observed,observed
            # Exercise SD's independent UDP and TCP business endpoints while
            # retaining the static route test above. The optional address must
            # already belong to this host; this test never configures interfaces.
            control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            control.bind(('127.0.0.1',0));control.settimeout(.1)
            multicast=multicast_peer(group='239.255.43.80');dynamic_sd=multicast.getsockname()[1]
            dynamic=config.replace('name="loopback"', 'name="dynamic"').replace('domain="loopback"','domain="dynamic"')
            dynamic=dynamic.replace('[[remote_services]]',f'''[domains.discovery]
local_port={dynamic_sd}
target="239.255.43.80:{dynamic_sd}"
[domains.discovery.find]
initial_delay_min_ms=0
initial_delay_max_ms=0
repetition_base_ms=20
repetitions=3
[[remote_services]]''',1)
            dynamic+='''[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.events]]
id=32770
transport="tcp"
groups=[1]
'''
            dynamic=dynamic.replace('tcp_port='+str(tcp.getsockname()[1]),'tcp_port='+str(tcp.getsockname()[1])+'\ngroups=[1]')
            def serve_sd():
                sequence=0
                while not stopped.is_set():
                    try:
                        ready=select.select([control,multicast],[],[],.1)[0]
                        if not ready:continue
                        b,peer=ready[0].recvfrom(65536)
                    except socket.timeout:continue
                    except OSError:return
                    try:
                        size=struct.unpack('!I',b[20:24])[0]
                        for start in range(24,24+size,16):
                            kind=b[start]
                            if kind==0:
                                sequence+=1
                                options=sd_endpoint(control)+endpoint(udp.getsockname()[1])+endpoint(tcp.getsockname()[1],ip=tcp_address,protocol=6)
                                control.sendto(packet(entry(1,count=2,first=1,ttl=30),options,session=sequence),peer)
                            elif kind==6 and int.from_bytes(b[start+9:start+12],'big'):
                                sequence+=1
                                control.sendto(packet(entry(7,counter=b[start+13]&15,ttl=3),session=sequence),peer)
                                at=28+size
                                while at<len(b):
                                    length=int.from_bytes(b[at:at+2],'big')+3
                                    if b[at+2]==4 and b[at+9] in (6,17):
                                        target=(socket.inet_ntoa(b[at+4:at+8]),int.from_bytes(b[at+10:at+12],'big'))
                                        (tcp_targets if b[at+9]==6 else event_targets).add(target)
                                    at+=length
                    except Exception as error:failures.append(repr(error))
            threading.Thread(target=serve_sd,daemon=True).start()
            try:
                s=socket.socket(socket.AF_UNIX);s.settimeout(6);s.connect(path)
                session=request(s,None,1,{'Attach':{'name':'dynamic-consumer','config':dynamic}})['Attached']['session']
                dynamic_key=dict(key,domain='dynamic')
                request(s,session,2,{'Use':{'service':dynamic_key}})
                time.sleep(.3)
                for seq,method in [(3,1),(4,2)]:
                    payload=b'different-transport-addresses'
                    result=request(s,session,seq,{'Call':{'service':dynamic_key,'method':method,'payload':list(payload),'timeout_ms':3000,'fire_and_forget':False}})
                    assert bytes(result['Response']['payload'])==payload
                request(s,session,5,{'Subscribe':{'service':dynamic_key,'events':[32769,32770]}})
                received={};end=time.monotonic()+5
                while len(received)<2 and time.monotonic()<end:
                    notice=recv(s).get('Event',{}).get('Notification')
                    if notice:received[notice['event']]=bytes(notice['payload'])
                assert received=={32769:b'udp-event',32770:b'tcp-event'},received
                assert {('tcp-method-address',tcp_address),('tcp-event-address',tcp_address)}<=observed,observed
                # Break the single RR/event connection. Subscription recovery
                # must establish exactly one replacement without a method call
                # acting as an accidental reconnect trigger.
                before=len(tcp_connections)
                active_clients=[client for client in tuple(tcp_clients) if client.getpeername() in tcp_targets]
                assert len(active_clients)==1,active_clients
                active_clients[0].shutdown(socket.SHUT_RDWR);active_clients[0].close()
                restored=False;notice=False;end=time.monotonic()+5;s.settimeout(.2)
                while time.monotonic()<end and not(restored and notice):
                    try:event=recv(s).get('Event',{})
                    except socket.timeout:continue
                    restored=restored or event.get('Subscription',{}).get('state')=='Active'
                    notice=notice or (len(tcp_connections)==before+1 and event.get('Notification',{}).get('event')==32770)
                assert restored and notice and len(tcp_connections)==before+1,(restored,notice,tcp_connections)
                s.settimeout(6)
                result=request(s,session,6,{'Call':{'service':dynamic_key,'method':2,'payload':list(b'after shared recovery'),'timeout_ms':3000,'fire_and_forget':False}})
                assert bytes(result['Response']['payload'])==b'after shared recovery'
                assert not failures,failures
                s.close()
            finally:control.close();multicast.close()
        except Exception:
            log.flush();log.seek(0);print(log.read());raise
        finally:
            p.send_signal(signal.SIGINT);p.wait(timeout=5);stopped.set();udp.close();tcp.close()
        rejected=[r['text'] for r in map(parse_record,(pathlib.Path(temp)/'device.log').read_text().splitlines()) if r['target']=='network.response']
        assert any('reason=client_id ' in r and 'svc=0x1234 method=0x0001' in r and 'ses=0x' in r for r in rejected),rejected
        assert any('reason=decode error=Truncated' in r and 'transport=udp' in r for r in rejected),rejected
    print(f'PASS independent static UDP/TP/TCP 0..65536 bytes; SD RR + UDP/TCP events / one shared reconnect with UDP=127.0.0.1 TCP={tcp_address}')
if __name__=='__main__':main()
