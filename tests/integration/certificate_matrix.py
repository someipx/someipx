"""Check the daemon as TLS/DTLS client against an independent OpenSSL server."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import platform
import select
import signal
import socket
import subprocess
import tempfile
import time

from ipc import PEERS, recv, send
from lifecycle_health import connect
from network_smoke import ROOT, port, request

OPENSSL = os.environ.get('OPENSSL_CLI', '/opt/homebrew/opt/openssl@3/bin/openssl'
                         if platform.system() == 'Darwin' else 'openssl')


def issue(directory):
    def run(*args):
        subprocess.run([OPENSSL, *args], cwd=directory, check=True, capture_output=True)
    for ca in ('ca', 'other'):
        run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-keyout', ca+'.key', '-out', ca+'.pem', '-days', '2', '-subj', '/CN='+ca,
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    (directory/'index').touch()
    (directory/'serial').write_text('1000\n')
    (directory/'ca.cnf').write_text('''[ca]
default_ca=issuer
[issuer]
database=index
serial=serial
new_certs_dir=.
certificate=ca.pem
private_key=ca.key
default_md=sha256
default_days=2
default_crl_days=2
policy=subject
unique_subject=no
x509_extensions=leaf
[subject]
commonName=supplied
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
''')
    run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
        '-keyout','leaf.key','-out','leaf.req','-subj','/CN=nonmatching-cn')
    for case in ('valid','expired','revoked'):
        dates = ['-startdate','20000101000000Z','-enddate','20000102000000Z'] if case == 'expired' else []
        run('ca','-batch','-config','ca.cnf','-notext','-in','leaf.req','-out',case+'.pem',*dates)
    run('ca','-config','ca.cnf','-revoke','revoked.pem')
    run('ca','-config','ca.cnf','-gencrl','-out','issuer.crl')
    (directory/'other-index').touch()
    (directory/'other.cnf').write_text((directory/'ca.cnf').read_text()
        .replace('database=index', 'database=other-index')
        .replace('certificate=ca.pem','certificate=other.pem')
        .replace('private_key=ca.key','private_key=other.key'))
    run('ca','-batch','-config','other.cnf','-notext','-in','leaf.req','-out','fresh.pem')
    run('ca','-config','other.cnf','-gencrl','-out','other.crl')


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try: proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait(); raise


def deployment(directory, transport, endpoint, trust='ca', name='localhost', timeout=2000):
    udp = transport == 'dtls'
    return f'''schema_version=1
[[domains]]
name="test"
interface="{'lo0' if platform.system() == 'Darwin' else 'lo'}"
address="127.0.0.1"
[[security_profiles]]
name="peer"
trust_file="{directory}/{trust}.pem"
crl_file="{directory}/{'issuer' if trust=='ca' else 'other'}.crl"
server_name="{name}"
handshake_timeout_ms={timeout}
[[remote_services]]
security="peer"
domain="test"
address="127.0.0.1"
service_id=100
instance_id=1
major=1
{'udp_port' if udp else 'tcp_port'}={endpoint}
[[remote_services.methods]]
id=1
transport="{transport}"
'''


def drained(path):
    ctl=[ROOT/'target/debug/someipxctl','--socket',path,'status']
    deadline=time.monotonic()+5
    while True:
        v=json.loads(subprocess.check_output(ctl,timeout=3))['Ok']['Snapshot']['value']
        if (v['applications']==v['resources']==v['pending_calls']==0 and
            not v['diagnostics']['security_profiles'] and
            not any(c['role']=='outbound' for c in v['connections']['active'])): return
        assert time.monotonic()<deadline,'old session/connection still alive'
        time.sleep(.01)

def start_peer(stack, directory, endpoint, transport, cert):
    udp = transport == 'dtls'
    peer = subprocess.Popen([OPENSSL,'s_server','-accept',f'127.0.0.1:{endpoint}','-quiet',
        '-dtls1_2' if udp else '-tls1_2','-cert',directory/(cert+'.pem'),'-key',directory/'leaf.key'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    stack.callback(stop,peer)
    # Observe the bound socket without claiming its port during server startup.
    deadline = time.monotonic()+4
    while True:
        if peer.poll() is not None:
            raise AssertionError(peer.stderr.read().decode())
        if platform.system() == 'Linux':
            table = Path('/proc/net/udp' if udp else '/proc/net/tcp')
            ready = any(row.split()[1].endswith(f':{endpoint:04X}') and
                        (udp or row.split()[3]=='0A') for row in table.read_text().splitlines()[1:])
        else:
            ready = subprocess.run(['/usr/sbin/lsof','-nP','-a','-p',str(peer.pid),
                f"-i{'UDP' if udp else 'TCP'}:{endpoint}"],capture_output=True).returncode == 0
        if ready: break
        assert time.monotonic()<deadline, 'OpenSSL listener startup'
        time.sleep(.01)
    return peer


def protected_call(path, daemon, config, peer, transport, valid):
    service = dict(domain='test',service_id=100,instance_id=1,major=1)
    with ExitStack() as stack:
        app = stack.enter_context(connect(path,daemon)); app.settimeout(5)
        session = request(app,None,1,{'Attach':{'name':'cert-consumer','config':config}})['Attached']['session']
        stack.enter_context(PEERS[app]['data'])
        seq=2
        request(app,session,seq,{'Use':{'service':service}})
        deadline=time.monotonic()+4
        while True:
            seq+=1; view=request(app,session,seq,'Snapshot')['Snapshot']['value']
            if any(s['discovered'] and s['providers'] and s['domain_online'] for s in view['objects']['services']): break
            assert time.monotonic()<deadline, 'static service not available'
            time.sleep(.01)
        seq+=1
        send(app,dict(id=seq,session=session,command={'Call':dict(service=service,method=1,payload=[65,66],
            timeout_ms=3500,fire_and_forget=False)}))
        if valid:
            packet=b''; deadline=time.monotonic()+4
            while len(packet)<18:
                assert select.select([peer.stdout],[],[],max(0,deadline-time.monotonic()))[0], 'no validated request'
                part=os.read(peer.stdout.fileno(),18-len(packet)); assert part; packet+=part
            assert packet[:4]==b'\x00\x64\x00\x01' and packet[14:]==b'\x00\x00AB',packet
            peer.stdin.write(packet[:14]+b'\x80'+packet[15:]); peer.stdin.flush()
        while True:
            reply=recv(app).get('Result',{})
            if reply.get('id')==seq: break
        result=reply['result']
        if valid:
            assert bytes(result['Ok']['Response']['payload'])==b'AB', result
        else:
            assert result['Err']['code']=='Transport', (transport,result)
            assert 'certificate verify failed' in result['Err']['message'].lower(), (transport,result)
            assert not select.select([peer.stdout],[],[],.05)[0], 'rejected peer received application data'
        view=request(app,session,seq+1,'Snapshot')['Snapshot']['value']
        assert view['pending_calls']==0
        assert not any(c['role']=='outbound' and c['transport'] in ('tcp','udp') for c in view['connections']['active'])
        if not valid:
            assert view['connections']['metrics']['handshake_failures']>0
            assert not any(s['transport_ready'] for s in view['objects']['services'])

    drained(path)


def one(directory, transport, case):
    path = str(directory/'ipc')
    endpoint = port(socket.SOCK_DGRAM if transport == 'dtls' else socket.SOCK_STREAM)
    cert = case if case in ('revoked','expired') else 'valid'
    trust = 'other' if case == 'unknown-ca' else 'ca'
    name = 'wrong.invalid' if case == 'wrong-san' else 'localhost'
    config = deployment(directory, transport, endpoint, trust, name)
    with ExitStack() as stack:
        daemon = subprocess.Popen([ROOT/'target/debug/someipxd','--socket',path])
        stack.callback(stop,daemon)
        with ExitStack() as server:
            peer=start_peer(server,directory,endpoint,transport,cert)
            protected_call(path,daemon,config,peer,transport,case=='valid')
        if case=='valid':
            # Same daemon, service, port, and server key; only the trusted issuer
            # changes. Check both refusal of the old cert and a fresh success.
            config=deployment(directory,transport,endpoint,'other')
            for cert in ('valid','fresh'):
                with ExitStack() as server:
                    peer=start_peer(server,directory,endpoint,transport,cert)
                    protected_call(path,daemon,config,peer,transport,cert=='fresh')
            print('PASS',transport,'CA replacement rejects old issuer and accepts fresh certificate',flush=True)
    assert daemon.returncode==0
    print('PASS',transport,case,flush=True)


def stalled(directory, transport, action):
    from service_tokens import Peer
    from discovery_smoke import packet, entry, option
    from sd_multicast import multicast_peer, unicast_peer, sd_endpoint
    group = '239.255.43.88'
    sid = 0x1234
    service = dict(domain='test',service_id=sid,instance_id=1,major=1)
    marker=b'no-early-application-data'
    udp=transport=='dtls'
    with ExitStack() as stack:
        listener=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
        listener.bind(('127.0.0.1',0)); listener.settimeout(5)
        endpoint=listener.getsockname()[1]
        if not udp: listener.listen()
        config=deployment(directory,transport,endpoint,timeout=500 if action=='timeout' else 3000).replace('service_id=100',f'service_id={sid}')
        if action=='withdraw':
            sd=stack.enter_context(multicast_peer(group=group))
            sdport=sd.getsockname()[1]
            control=stack.enter_context(unicast_peer(exclude_ports=(sdport,endpoint)))
            config=config.replace('[[security_profiles]]',f'[domains.discovery]\nlocal_port={sdport}\ntarget="{group}:{sdport}"\n[domains.discovery.find]\n[[security_profiles]]')
            config=config.replace('[[remote_services]]\nsecurity="peer"\ndomain="test"\naddress="127.0.0.1"', '[[remote_services]]\nsecurity="peer"\ndomain="test"')
        path=str(directory/'ipc')
        daemon=subprocess.Popen([ROOT/'target/debug/someipxd','--socket',path]); stack.callback(stop,daemon)
        with connect(path,daemon): pass
        app=Peer(path,'blocked-call',config)
        stack.enter_context(app.socket); data=stack.enter_context(PEERS[app.socket]['data'])
        app.socket.settimeout(6)
        app.ok({'Use':{'service':service}})
        deadline=time.monotonic()+3
        if action=='withdraw':
            option_bytes=bytearray(option(endpoint))
            option_bytes[9]=17 if udp else 6
            options=bytes(option_bytes)+sd_endpoint(control)
            while True:
                assert time.monotonic()<deadline,'Find deadline'
                wire,_=sd.recvfrom(4096)
                if len(wire)>=40 and wire[24]==0 and wire[28:30]==b'\x12\x34':break
            control.sendto(packet(entry(1,ttl=30,count=2),options),(group,sdport))
        while True:
            v=app.ok('Snapshot')['Snapshot']['value']
            if any(s['discovered'] and s['providers'] and s['domain_online'] for s in v['objects']['services']):break
            assert time.monotonic()<deadline, 'no service'
            time.sleep(.01)
        call=app.submit({'Call':dict(service=service,method=1,payload=list(marker),timeout_ms=5000,fire_and_forget=False)})
        peer=listener if udp else stack.enter_context(listener.accept()[0])
        peer.settimeout(5)
        hello=peer.recv(4096)
        assert hello[0]==22 and marker not in hello
        if action=='cancel':
            app.ok({'Cancel':{'operation':call,'deadline_elapsed':False}})
        elif action=='withdraw':
            control.sendto(packet(entry(1,ttl=0,count=2),options,session=2),(group,sdport))
        elif action=='disconnect':
            peer.close()
        elif action=='replace':
            data.close(); app.socket.close()
        if action!='replace':
            result=app.result(call)
            code=result.get('Err',{}).get('code')
            expected={'cancel':{'Cancelled'},'withdraw':{'Unavailable'},'timeout':{'Timeout'},'disconnect':{'Transport','Timeout'}}
            assert code in expected[action], (action, transport, result)
            if action=='withdraw':
                assert code=='Unavailable'
            assert app.ok('Snapshot')['Snapshot']['value']['pending_calls']==0
            data.close();app.socket.close()
        drained(path)
        if action=='replace':
            new=Peer(path,'new-security-owner',config.replace('/ca.pem','/other.pem'))
            stack.enter_context(new.socket); new_data=stack.enter_context(PEERS[new.socket]['data'])
            diag = new.ok('Snapshot')['Snapshot']['value']['diagnostics']
            assert diag['security_profiles']==['peer'], diag
            new_data.close();new.socket.close();drained(path)
        if peer.fileno()!=-1:
            peer.setblocking(False)
            while select.select([peer],[],[],.05)[0]:
                try: part=peer.recv(8192)
                except ConnectionResetError: break
                if not part:break
                assert marker not in part,'application data sent before authentication'
    assert daemon.returncode==0
    print('PASS',transport,'handshake',action,flush=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='sx-certs-') as tmp:
        directory=Path(tmp);issue(directory)
        for transport in ('tls','dtls'):
            for case in ('valid','expired','revoked','unknown-ca','wrong-san'):
                one(directory,transport,case)
            for action in ('cancel','withdraw','replace','timeout','disconnect'):
                stalled(directory,transport,action)
