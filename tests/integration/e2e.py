"""Two daemons force the 32 KiB calls onto UDP/TP rather than a local shortcut."""
import os
import socket
import subprocess
import tempfile
from pathlib import Path
from contextlib import ExitStack
from select import select
from time import monotonic, sleep
from network_smoke import ROOT, port

DEBUG = ROOT/'target/debug'
SM = ('state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,'
      'min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,'
      'max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}')


def config(udp, source=None, endpoint=None, mixed=False, *, local_ip="127.0.0.1",
           peer_ip="127.0.0.1", interface=None):
    role = 'remote_services' if source else 'services'
    address = f"address='{peer_ip}'" if source else ''
    interface = interface or ('lo0' if os.uname().sysname=='Darwin' else 'lo')
    text = f"""schema_version=1
[[domains]]
name='loop'
interface='{interface}'
address='{local_ip}'
[[{role}]]
domain='loop'
service_id=4660
instance_id=1
major=1
udp_port={udp}
{address}
"""
    for member, profile, bits in [(1,'p44m',128) if mixed else (1,'p07m',192),(2,'p07',224),(5,'p07',224) if mixed else (5,'p07m',192)]:
        src = f',source_id={source}' if source and profile.endswith('m') else ''
        flags = "fire_and_forget=true\n" if member==5 else ""
        text += (f"[[{role}.methods]]\nid={member}\ntransport='udp'\n{flags}"
                 f"e2e={{profile='{profile}',data_id={member},min_data_length={bits},"
                 f"max_data_length={524280 if profile=='p44m' else 524288},max_delta_counter=1,{SM}{src}}}\n")
    standard=f"e2e={{profile='p04',data_id=7,min_data_length=160,max_data_length=168,max_delta_counter=2,{SM}}}\n"
    for member in [3,4]:
        text += f"[[{role}.methods]]\nid={member}\ntransport='udp'\n"
        if mixed:
            src=f",source_id={source}" if source else ""
            profile,bits=('p08m',160) if member==3 else ('p04m',128)
            text+=f"e2e={{profile='{profile}',data_id={member},min_data_length={bits},max_data_length={bits+8},max_delta_counter=2,{SM}{src}}}\n"
    text+=f"[[{role}.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n"
    if mixed: text+=standard
    text+=f"[[{role}.fields]]\ngetter=3\nsetter=4\nnotifier=32769\n"
    if not mixed: text+=standard
    if endpoint:
        link=f"static_subscription={{groups=[1],local_endpoint='{local_ip}:{endpoint}'}}" if source else f"static_subscribers=[{{group=1,endpoint='{peer_ip}:{endpoint}'}}]"
        text=text.replace(f"udp_port={udp}",f"udp_port={udp}\n{link}")
    return text


def crc64(data):
    crc=(1<<64)-1
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc=(crc>>1) ^ (0xc96c5795d7870f42 if crc&1 else 0)
    return crc ^ ((1<<64)-1)


def serve_fault_responses(net, ordinary):
    import struct
    for step in range(9):
        raw,addr=net.recvfrom(2048)
        assert raw[14]==0 and raw[-1]==step
        crc, length, counter, data_id=struct.unpack('>QIII',raw[16:36])
        prefix=raw[8:16] if ordinary else b''
        assert crc==crc64(prefix+raw[24:]) and (length,counter,data_id)==((29 if ordinary else 25),step,(2 if ordinary else 1))
        if step==8: break
        header=raw[:14]+bytes([0x80,0xc0 if ordinary else 0])
        body=struct.pack('>III',length,counter+(step==5),data_id)
        if ordinary:
            prefix=bytearray(header[8:16])
            if step==6: prefix[6]^=1
            if step==7: prefix[7]=0
        else:
            source,=struct.unpack('>I',raw[36:40])
            assert source==37
            body+=struct.pack('>I',(source+(step==6)) | ((5 if step==7 else 4)<<28))
        body+=raw[-1:]
        net.sendto(header+struct.pack('>Q',crc64(prefix+body)^(step==2))+body,addr)


def fault_responses(work, ipc, peer, ordinary):
    # Independent response encoder, including the raw Return Code before masking.
    mode='ordinary-faults' if ordinary else 'faults'
    with socket.socket(type=socket.SOCK_DGRAM) as net:
        net.bind(('127.0.0.1',0))
        net.settimeout(5)
        path=work/f'{mode}.toml'
        path.write_text(config(net.getsockname()[1],37).replace("'loop'",f"'{mode}'"))
        client=subprocess.Popen([peer,mode,ipc,path])
        try:
            serve_fault_responses(net, ordinary)
            assert client.wait(7)==0
        finally:
            if client.poll() is None:client.terminate();client.wait()
    print(f'PASS {mode}: damaged CRC, correlation, raw header, deadline and SM recovery')


def reordered_responses(work, ipc, peer):
    import struct
    with socket.socket(type=socket.SOCK_DGRAM) as net:
        net.bind(('127.0.0.1',0));net.settimeout(5)
        cfg=work/'reordered.toml'
        cfg.write_text(config(net.getsockname()[1],37).replace("'loop'","'reordered'"))
        client=subprocess.Popen([peer,'reordered',ipc,cfg],stdin=subprocess.PIPE)
        def reply(packet):
            raw,addr=packet
            assert raw[14:16]==b'\0\0' and crc64(raw[24:])==int.from_bytes(raw[16:24],'big')
            length,counter,identifier,source=struct.unpack('>IIII',raw[24:40])
            assert (length,identifier,source)==(25,1,37)
            body=struct.pack('>IIII',length,counter,identifier,(4<<28)|source)+raw[-1:]
            net.sendto(raw[:14]+b'\x80\0'+struct.pack('>Q',crc64(body))+body,addr)
        try:
            packets=sorted([net.recvfrom(256),net.recvfrom(256)],key=lambda p:p[0][-1])
            assert [p[0][-1] for p in packets]==[1,2]
            reply(packets[1]);reply(packets[0])
            late=net.recvfrom(256);assert late[0][-1]==3
            client.stdin.write(b'x');client.stdin.flush()
            live=net.recvfrom(256);assert live[0][-1]==4
            reply(late);reply(live)
            assert client.wait(6)==0
        finally:
            if client.poll() is None:client.terminate();client.wait()
    print('PASS reverse-order P07m replies, cancellation and late reply isolation')


def concurrent_ordinary(work, ipc, peer):
    """Single app concurrently calling multiple Ordinary Profile methods and services
    (all starting at session_id=1 under one client_id) plus a plain non-E2E service
    on the same shared outbound Association."""
    import struct
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    with socket.socket(type=socket.SOCK_DGRAM) as net:
        net.bind(('127.0.0.1', 0))
        net.settimeout(5)
        udp = net.getsockname()[1]
        cfg = work / 'concurrent-ordinary.toml'
        cfg.write_text(f"""schema_version=1
[[domains]]
name='concurrent-ordinary'
interface='{interface}'
address='127.0.0.1'
[[remote_services]]
address='127.0.0.1'
domain='concurrent-ordinary'
service_id=4660
instance_id=1
major=1
udp_port={udp}
[[remote_services.methods]]
id=2
transport='udp'
e2e={{profile='p07',data_id=2,min_data_length=224,max_data_length=524288,max_delta_counter=1,{SM}}}
[[remote_services.methods]]
id=6
transport='udp'
e2e={{profile='p07',data_id=6,min_data_length=224,max_data_length=524288,max_delta_counter=1,{SM}}}
[[remote_services]]
address='127.0.0.1'
domain='concurrent-ordinary'
service_id=4661
instance_id=1
major=1
udp_port={udp}
[[remote_services.methods]]
id=2
transport='udp'
e2e={{profile='p07',data_id=2,min_data_length=224,max_data_length=524288,max_delta_counter=1,{SM}}}
[[remote_services]]
address='127.0.0.1'
domain='concurrent-ordinary'
service_id=4662
instance_id=1
major=1
udp_port={udp}
[[remote_services.methods]]
id=2
transport='udp'
""")
        client = subprocess.Popen([peer, 'concurrent-ordinary', ipc, cfg])
        try:
            packets = [net.recvfrom(512) for _ in range(4)]
            by_key = {}
            for raw, addr in packets:
                service_id, method_id, _, client_id, session_id = struct.unpack('>HHIHH', raw[:12])
                by_key[(service_id, method_id)] = (raw, addr, client_id, session_id)
            assert set(by_key) == {(4660, 2), (4660, 6), (4661, 2), (4662, 2)}, by_key.keys()
            # All three Ordinary Profile calls share the exact same (client_id, session_id=1).
            ordinary_ids = {
                (by_key[k][2], by_key[k][3]) for k in ((4660, 2), (4660, 6), (4661, 2))
            }
            assert len(ordinary_ids) == 1, ordinary_ids
            e2e_client_id, e2e_session_id = next(iter(ordinary_ids))
            assert e2e_session_id == 1
            # The plain non-E2E service uses the association's own client_id lease.
            assert by_key[(4662, 2)][2] != e2e_client_id
            # Reply in reverse order.
            for key in ((4662, 2), (4661, 2), (4660, 6), (4660, 2)):
                raw, addr, _, _ = by_key[key]
                header = raw[:14] + b'\x80\x00'
                if key == (4662, 2):
                    assert raw[16:] == bytes([44])
                    net.sendto(header + raw[16:], addr)
                else:
                    crc, length, counter, data_id = struct.unpack('>QIII', raw[16:36])
                    assert crc == crc64(raw[8:16] + raw[24:])
                    assert (length, counter, data_id) == (29, 0, key[1])
                    body = struct.pack('>III', length, counter, data_id) + raw[-1:]
                    net.sendto(header + struct.pack('>Q', crc64(header[8:16] + body)) + body, addr)
            assert client.wait(6) == 0
        finally:
            if client.poll() is None:
                client.terminate()
                client.wait()
    print('PASS concurrent Ordinary Profile methods/services and mixed plain service on shared Association')


def request_errors(udp, host="127.0.0.1"):
    # The same SOME/IP client and endpoint carry two independent Method Source IDs.
    import struct
    with socket.socket(type=socket.SOCK_DGRAM) as net:
        net.connect((host,udp)); net.settimeout(3)
        for session,(source,counter,bad,rc) in enumerate([
                (91,0,False,0),(92,0,False,0),(91,0,False,11),
                (91,1,True,13),(92,1,False,0),(91,1,False,0)],1):
            body=struct.pack('>IIII',25,counter,1,source)+b'z'
            header=struct.pack('>HHIHHBBBB',4660,1,33,7,session,1,1,0,0)
            net.send(header+struct.pack('>Q',crc64(body)^bad)+body)
            raw=net.recv(256)
            assert raw[:4]==header[:4] and raw[8:14]==header[8:14]
            assert raw[14:16]==bytes([0x81 if rc else 0x80,rc])
            if bad:
                assert len(raw)==16
            else:
                value=b'' if rc else b'z'
                expected=struct.pack('>IIII',24+len(value),counter,1,((5 if rc else 4)<<28)|source)+value
                assert raw[16:]==struct.pack('>Q',crc64(expected))+expected
    print('PASS independent Source IDs, protected repeated error and untrusted CRC')


def main():
    with tempfile.TemporaryDirectory(prefix='sx-e2e-',dir='/tmp') as directory:
        work = Path(directory)
        c = work/'c-provider'
        subprocess.run([os.getenv('CC','cc'),'-std=c99','-pedantic','-Wall','-Wextra','-Werror',
                        '-I',ROOT/'crates/sdk-c/include',Path(__file__).with_name('e2e_provider.c'),
                        '-L',DEBUG,f'-Wl,-rpath,{DEBUG}','-lsomeipx_sdk_c','-o',c],check=True)
        peer = DEBUG/'examples/e2e_peer'
        for language in ('Rust','C99'):
            udp = port(socket.SOCK_DGRAM)
            endpoint = port(socket.SOCK_DGRAM)
            mixed=language=="C99"
            provider = config(udp,endpoint=endpoint,mixed=mixed)
            path = work/'provider.toml'
            path.write_text(provider)
            with ExitStack() as stack:
                sockets=[]
                for n in (0,1):
                    ipc=work/f'{language}-{n}.sock'
                    startup=[]
                    if n==1:
                        declared=work/'declared-client.toml'
                        declared.write_text(config(udp,1,endpoint,mixed))
                        startup=['--config',declared]
                    daemon=subprocess.Popen([DEBUG/'someipxd','--socket',ipc,*startup])
                    def stop(d=daemon):
                        d.terminate(); d.wait(timeout=5)
                    stack.callback(stop)
                    end=monotonic()+5
                    while not ipc.exists():
                        assert daemon.poll() is None and monotonic()<end
                        sleep(.01)
                    sockets.append(ipc)
                cmd=[peer,'provider',sockets[0],path] if language=='Rust' else [c,sockets[0],provider]
                server=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE)
                def finish():
                    server.stdin.close(); assert server.wait(8)==0
                stack.callback(finish)
                assert select([server.stdout],[],[],6)[0] and server.stdout.readline()==b'READY\n'
                clients=[]
                for i,name in enumerate(('client-a','client-b'),1):
                    cfg=work/f'{name}.toml'
                    cfg.write_text(config(udp,i,endpoint,mixed))
                    child=subprocess.Popen([peer,name,sockets[1],cfg])
                    clients.append(child)
                results=[p.wait(timeout=25) for p in clients]
                assert results==[0,0],(language,results)
                assert select([server.stdout],[],[],5)[0] and server.stdout.readline()==b'FF 42\n'
                if language=='Rust':
                    request_errors(udp)
                    reordered_responses(work,sockets[1],peer)
                    concurrent_ordinary(work,sockets[1],peer)
                    for ordinary in (False,True): fault_responses(work,sockets[1],peer,ordinary)
                    cfg=work/'local-client.toml'
                    cfg.write_text(config(udp,3))
                    subprocess.run([peer,'local-client',sockets[0],cfg],check=True,timeout=20)
            print(f'PASS Rust clients ↔ {language} provider: UDP-TP, source isolation, correlated errors, SM and protected Field')
if __name__=='__main__':
    main()
