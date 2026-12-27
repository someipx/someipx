#!/usr/bin/env python3
"""Independent stdlib SOME/IP peer; does not import the Rust codec under test."""
import json, os, pathlib, socket, struct, subprocess, tempfile, threading, time, signal
ROOT=pathlib.Path(__file__).resolve().parents[2]
def port(kind):
    with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
from ipc import exact, send, recv
def request(s,session,seq,cmd):
    send(s,{'id':seq,'session':session,'command':cmd})
    while True:
        m=recv(s)
        if 'Result' in m and m['Result']['id']==seq:
            assert 'Ok' in m['Result']['result'],m
            return m['Result']['result']['Ok']
def wire(payload,method=1,session=1,kind=0):
    return struct.pack('!HHIHHBBBB',0x1234,method,len(payload)+8,0x41,session,1,1,kind,0)+payload
def segments(data,session):
    if len(data)<=1400:return [wire(data,session=session)]
    return [wire(struct.pack('!I',i|(1 if i+1392<len(data) else 0))+data[i:i+1392],session=session,kind=0x20) for i in range(0,len(data),1392)]
def udp_result(sock, expected_size=None):
    parts={};end=None
    while True:
        b,_=sock.recvfrom(65536);sid,method,length,client,session,pv,iv,kind,rc=struct.unpack('!HHIHHBBBB',b[:16]);assert length+8==len(b);assert (sid,method,client,pv,iv,rc)==(0x1234,1,0x41,1,1,0)
        if kind==0x80:
            if expected_size is not None:assert expected_size<=1400
            return b[16:]
        assert kind==0xa0
        if expected_size is not None:
            assert expected_size>1400 and len(b)<=1416
        word=struct.unpack('!I',b[16:20])[0];offset=word&~15;payload=b[20:];parts[offset]=payload
        if word&1:
            assert len(payload)%16==0
            if expected_size is not None:assert len(payload)==1392
        else:end=offset+len(payload)
        if end is not None and sum(map(len,parts.values()))==end:return b''.join(parts[k] for k in sorted(parts))
def main():
    udp,tcp=port(socket.SOCK_DGRAM),port(socket.SOCK_STREAM)
    text=(ROOT/'examples/server.toml').read_text().replace('30501',str(udp)).replace('30502',str(tcp)).replace('interface = "lo0"', 'interface = "lo0"' if os.uname().sysname=='Darwin' else 'interface = "lo"')
    key={'domain':'loopback','service_id':0x1234,'instance_id':1,'major':1}
    with tempfile.TemporaryDirectory(prefix='someipx-network-') as temp:
        path=str(pathlib.Path(temp)/'sdk.sock');log=open(pathlib.Path(temp)/'daemon.log','w+')
        process=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',path],stdout=log,stderr=log)
        try:
            # A bound Unix socket path can appear before listen() is ready.
            # Wait for the actual connection, keeping process/deadline failures visible.
            end=time.monotonic()+2
            while True:
                assert process.poll() is None, 'daemon exited before accepting IPC'
                app=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);app.settimeout(5)
                try:
                    app.connect(path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    app.close()
                    if time.monotonic()>=end:raise
                    time.sleep(.01)
            attached=request(app,None,1,{'Attach':{'name':'provider','config':text}});session=attached['Attached']['session']
            for seq,method in [(2,1),(3,2),(4,3)]:request(app,session,seq,{'RegisterMethod':{'service':key,'method':method}})
            request(app,session,5,{'Provide':{'service':key}})
            deadline=time.monotonic()+5
            while True:
                status=json.loads(subprocess.check_output([ROOT/'target/debug/someipxctl','--socket',path,'status']))
                active=status['Ok']['Snapshot']['value']['connections']['active']
                endpoints=[c for c in active if c['transport']=='udp' and c['local']==f'127.0.0.1:{udp}' and c['socket_ready']]
                if endpoints:break
                assert time.monotonic()<deadline,active
                time.sleep(.01)
            endpoint,=endpoints
            buffers=endpoint['udp_buffers']
            scale=2 if os.uname().sysname in ('Linux','Android') else 1
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as reference:
                for direction,option in [('receive',socket.SO_RCVBUF),('send',socket.SO_SNDBUF)]:
                    requested=buffers[direction+'_requested_bytes']
                    assert requested==1048576,buffers
                    reference.setsockopt(socket.SOL_SOCKET,option,requested)
                    actual=reference.getsockopt(socket.SOL_SOCKET,option)
                    assert buffers[direction+'_actual_bytes']==actual,buffers
                    assert buffers[direction+'_limited']==(actual<scale*requested),buffers
            assert endpoint['udp_socket_drops']==(0 if os.uname().sysname=='Linux' else None),endpoint
            assert all('udp_buffers' not in c for c in active if c['transport']=='tcp')
            failures=[];stop=threading.Event()
            def handler():
                seq=6
                try:
                    while not stop.is_set():
                        m=recv(app);inv=m.get('Event',{}).get('Invocation')
                        if inv:
                            context=inv['context']; origin=context['origin']['Network']
                            assert origin['transport']==('Tcp' if inv['method']==2 else 'Udp'),origin
                            assert origin['client_id']==0x41 and context['trace_id']==inv['token'],context
                            assert context['deadline_unix_ms'] and context['daemon_boot'],context
                        if inv and not inv['fire_and_forget']:
                            send(app,{'id':seq,'session':session,'command':{'Reply':{'token':inv['token'],'return_code':0,'payload':inv['payload']}}});seq+=1
                except (EOFError,OSError):pass
                except Exception as e:failures.append(repr(e))
            thread=threading.Thread(target=handler,daemon=True);thread.start();time.sleep(.2)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as remote:
                remote.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2*1024*1024)
                remote.settimeout(5)
                for sid,n in enumerate([0,32,1399,1400,1401,4096,65536,1048576],1):
                    payload=bytes(i%251 for i in range(n))
                    for b in segments(payload,sid):
                        remote.sendto(b,('127.0.0.1',udp))
                        if n>65536:time.sleep(.0002)
                    assert udp_result(remote,n)==payload
                remote.sendto(wire(b'ff',method=3,session=9,kind=1),('127.0.0.1',udp));remote.settimeout(.1)
                try:remote.recvfrom(65536);raise AssertionError('FF received response')
                except socket.timeout:pass
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as remote:
                remote.settimeout(2)
                malformed=bytearray(wire(b'',method=1,session=30));malformed[12]=2
                remote.sendto(malformed,('127.0.0.1',udp));reply,_=remote.recvfrom(1500);assert reply[14:16]==b'\x81\x07'
                malformed=bytearray(wire(b'',method=1,session=31));malformed[4:8]=struct.pack('!I',100)
                remote.sendto(malformed,('127.0.0.1',udp));reply,_=remote.recvfrom(1500);assert reply[14:16]==b'\x81\x09'
                malformed=bytearray(wire(b'',method=3,session=32,kind=0));malformed[12]=2
                remote.sendto(malformed,('127.0.0.1',udp));remote.settimeout(.1)
                try:remote.recvfrom(1500);raise AssertionError('configured FF must stay silent even with forged RR type')
                except socket.timeout:pass
            with socket.create_connection(('127.0.0.1',tcp),timeout=3) as bad_tcp:
                malformed=bytearray(wire(b'',method=2,session=33));malformed[12]=2;bad_tcp.sendall(malformed)
                assert exact(bad_tcp,16)[14:16]==b'\x81\x07'
            with socket.create_connection(('127.0.0.1',tcp),timeout=3) as tp_tcp:
                tp_tcp.sendall(wire(b'\x00\x00\x00\x00bad',method=2,session=34,kind=0x20))
                try:assert tp_tcp.recv(1)==b''
                except ConnectionResetError:pass
            with socket.create_connection(('127.0.0.1',tcp),timeout=3) as remote:
                payload=b'tcp-stream'*400
                for x in wire(payload,method=2,session=10):remote.sendall(bytes([x]))
                h=exact(remote,16);assert h[14:16]==b'\x80\x00';assert exact(remote,struct.unpack('!I',h[4:8])[0]-8)==payload
            assert not failures,failures
            stop.set();app.close();process.send_signal(signal.SIGINT);process.wait(timeout=5);assert process.returncode==0;assert not os.path.exists(path)
            print('PASS independent UDP/TP 0..1048576, FF silence, malformed UDP/TCP errors, TP-on-TCP rejection, bytewise TCP, graceful shutdown')
        finally:
            if process.poll() is None:process.kill();process.wait()
            log.seek(0);output=log.read();log.close()
            if process.returncode:print(output)
if __name__=='__main__':main()
