"""Functional, E2E, secure and performance checks on a pair of SSH hosts."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'tests/integration'), str(ROOT/'tests/performance')]
from remote_run import Run, add_hosts, hosts
import e2e


def bundle(node):
    """Deploy the small Python test sources, never the controller's build tree."""
    import io
    import tarfile
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:gz') as archive:
        for directory in ('acceptance', 'integration', 'performance'):
            for file in (ROOT/'tests'/directory).glob('*.py'):
                archive.add(file, arcname='tests/'+directory+'/'+file.name)
    node.host.run(['mkdir', '-p', str(node.work/'tools')])
    node.host.run(['tar', 'xzf', '-', '-C', str(node.work/'tools')], input=data.getvalue())


def worker(node, *arguments):
    return ['python3', str(node.work/'tools/tests/acceptance/physical.py'), '_worker', *map(str, arguments)]


def wait_success(process, timeout=40):
    code = process.wait(timeout=timeout)
    if code != 0:
        raise RuntimeError(f'network test process exited with {code}; see process log')


def c_case(run, nodes):
    for n in nodes:
        script = '''set -eu
cd "$1"
cc -std=c99 -pedantic -Wall -Wextra -Werror -O2 -pthread -I"$3" -Iexamples examples/c_typed_codec_probe.c examples/idl/generated/vehicle.c -L"$4" -lsomeipx_sdk_c -Wl,-rpath,"$PWD/$4" -o "$2"
case "$(uname -s)" in
  Darwin) otool -L "$2" ;;
  Linux) ldd "$2" ;;
  *) echo 'C probe requires Linux or macOS' >&2; exit 1 ;;
esac
'''
        with (run.output/(n.label+'-compile.log')).open('w') as log:
            n.host.run(['sh', '-c', script, 'sh', n.host.root, str(n.work/'c-peer'),
                        'include' if n.packages else 'crates/sdk-c/include',
                        'lib' if n.packages else 'target/release'],stdout=log)
        config = (ROOT/'examples/sdk-example.toml').read_text().replace('"lo0"',json.dumps(n.host.interface)).replace('127.0.0.1',n.host.ip)
        config = config.replace('[[services]]','[domains.discovery]\nlocal_port=30490\ntarget="239.255.43.78:30490"\n[[services]]')
        run.daemon(n, config, log_level='debug')
    for provider, consumer in (nodes, nodes[::-1]):
        p = run.spawn(provider, [provider.work/'c-peer', provider.work/'sdk', provider.work/'config.toml', 'provider'], 'provider')
        c = run.spawn(consumer, [consumer.work/'c-peer', consumer.work/'sdk', consumer.work/'config.toml', 'consumer'], 'consumer')
        wait_success(c); wait_success(p)
        run.record('c99_pass', provider=provider.label, consumer=consumer.label,
                   idle={n.label:n.idle() for n in nodes})


def e2e_case(run, nodes):
    for provider, consumer in (nodes, nodes[::-1]):
        for mixed in (False, True):
            # A fresh pair of daemons isolates ordinary and method-profile receive histories.
            for n in nodes:
                cfg = e2e.config(32971, 1 if n is consumer else None, 32973, mixed,
                    local_ip=n.host.ip, peer_ip=(provider if n is consumer else consumer).host.ip,
                    interface=n.host.interface)
                run.daemon(n, cfg)
            p = run.spawn(provider, [provider.binary('e2e_peer'), 'provider', provider.work/'sdk', provider.work/'config.toml'], 'provider', stdin=subprocess.PIPE)
            time.sleep(.5)
            c = run.spawn(consumer, [consumer.binary('e2e_peer'), 'client-a', consumer.work/'sdk', consumer.work/'config.toml'], 'consumer')
            wait_success(c)
            # Independent sources also exercise CRC failure, repeated counters and recovery.
            q = run.spawn(consumer, worker(consumer, 'request-errors', provider.host.ip, 32971), 'request-errors') if not mixed else None
            if q: wait_success(q)
            p.stdin.close(); wait_success(p)
            run.record('e2e_business_pass', provider=provider.label, mixed=mixed,
                       idle={n.label:n.idle() for n in nodes})
            for n in nodes:
                proc, pid = n.processes['daemon']; n.host.finish(proc, pid)
        for ordinary in (False, True):
            cfg = e2e.config(32974, 37, local_ip=consumer.host.ip,
                             peer_ip=provider.host.ip, interface=consumer.host.interface)
            run.daemon(consumer, cfg)
            server = run.spawn(provider, worker(provider, 'faults', provider.host.ip, 32974,
                                               int(ordinary), provider.work/'ready'), 'faults')
            provider.wait_file('ready', server)
            client = run.spawn(consumer, [consumer.binary('e2e_peer'),
                'ordinary-faults' if ordinary else 'faults', consumer.work/'sdk', consumer.work/'config.toml'], 'consumer')
            wait_success(client); wait_success(server)
            provider.host.run(['rm', str(provider.work/'ready')])
            run.record('e2e_faults_pass', consumer=consumer.label, ordinary=ordinary,
                       idle=consumer.idle())
            proc,pid=consumer.processes['daemon']; consumer.host.finish(proc,pid)


def secure_config(node, peer, directory, provider, certificate='valid', trust='ca', name='localhost'):
    role = 'services' if provider else 'remote_services'
    text = f'''schema_version=1
[[domains]]
name="secure"
interface="{node.host.interface}"
address="{node.host.ip}"
[[security_profiles]]
name="test"
trust_file="{directory}/{trust}.pem"
certificate_file="{directory}/{certificate}.pem"
private_key_file="{directory}/leaf.key"
server_name="{name}"
handshake_timeout_ms=1500
[[{role}]]
domain="secure"
service_id=27233
instance_id=1
major=1
security="test"
udp_port=33071
tcp_port=33072
'''
    if not provider:text += f'address="{peer.host.ip}"\n'
    for m,t in ((1,'dtls'),(2,'tls'),(3,'dtls')):
        text += f'[[{role}.methods]]\nid={m}\ntransport="{t}"\n'
    if provider:text += f'[[{role}.events]]\nid=32769\ntransport="dtls"\ngroups=[1]\n'
    return text


def security_case(run, nodes):
    from certificate_matrix import issue
    certs = run.output/'certificates'; certs.mkdir(); issue(certs.resolve())
    for n in nodes:
        for file in certs.iterdir():
            if file.suffix in ('.pem','.key'):n.write('certs/'+file.name,file.read_text())
    for provider, consumer in (nodes, nodes[::-1]):
        for case in ('valid','expired','untrusted','mismatch'):
            for n in nodes:
                cfg = secure_config(n, consumer if n is provider else provider, n.work/'certs', n is provider,
                    certificate='expired' if case=='expired' and n is provider else 'valid',
                    trust='other' if case=='untrusted' and n is consumer else 'ca',
                    name='wrong.invalid' if case=='mismatch' and n is consumer else 'localhost')
                run.daemon(n,cfg)
            p = run.spawn(provider,[provider.binary('performance-server'), provider.work/'sdk',
                                    provider.work/'config.toml',provider.work/'control'],'provider')
            provider.wait_file('control.ready',p)
            c = run.spawn(consumer,worker(consumer,'secure-client',consumer.work/'sdk',
                          consumer.work/'config.toml',int(case!='valid')),'consumer')
            wait_success(c,30)
            provider.write('control','stop'); wait_success(p)
            provider.host.run(['rm',str(provider.work/'control'),str(provider.work/'control.ready')])
            run.record('secure_pass',provider=provider.label,case=case,
                       idle={n.label:n.idle() for n in nodes})
            for n in nodes:
                proc,pid=n.processes['daemon'];n.host.finish(proc,pid)


def performance_case(run, nodes, args):
    for provider, consumer in (nodes, nodes[::-1]):
        from run_vm import configs
        cfg,_=configs(provider.host.ip)
        cfg=cfg.replace('interface="enp0s1"',f'interface="{provider.host.interface}"')
        run.daemon(provider,cfg)
        p=run.spawn(provider,[provider.binary('performance-server'),provider.work/'sdk',provider.work/'config.toml',provider.work/'control'],'provider')
        provider.wait_file('control.ready',p)
        c=run.spawn(consumer,worker(consumer,'performance',provider.host.ip,consumer.host.ip,
             consumer.work/'performance.jsonl',args.samples,args.events),'consumer')
        consumer.wait_file('performance.jsonl.burst-ready',c,timeout=1200)
        provider.write('control',f'notify physical 65536 {args.events} 5000')
        wait_success(c,1800)
        consumer.host.fetch(consumer.work/'performance.jsonl',run.output/(provider.label+'-performance.jsonl'))
        provider.write('control','stop');wait_success(p)
        run.record('performance_done',provider=provider.label,idle=provider.idle())
        proc,pid=provider.processes['daemon'];provider.host.finish(proc,pid)


def run_worker(argv):
    mode,*args=argv
    if mode in ('load-rr', 'load-fanout'):
        from physical_load import worker as load_worker
        return load_worker([mode.removeprefix('load-'), *args])
    if mode=='faults':
        address,port,ordinary,ready=args
        with socket.socket(type=socket.SOCK_DGRAM) as net:
            net.bind((address,int(port)));net.settimeout(15);Path(ready).touch()
            e2e.serve_fault_responses(net,bool(int(ordinary)))
    elif mode=='request-errors':e2e.request_errors(int(args[1]),args[0])
    elif mode=='secure-client':
        from network_smoke import request
        from ipc import PEERS,send,recv
        path,config,rejected=args
        with socket.socket(socket.AF_UNIX) as app:
            app.connect(path)
            app.settimeout(8)
            session=request(app,None,1,{'Attach':dict(name='secure-consumer',config=Path(config).read_text())})['Attached']['session']
            key=dict(domain='secure',service_id=27233,instance_id=1,major=1)
            request(app,session,2,{'Use':dict(service=key)})
            sequence=3
            deadline=time.monotonic()+8
            while True:
                view=request(app,session,sequence,'Snapshot')['Snapshot']['value'];sequence+=1
                if any(s['discovered'] and s['providers'] and s['domain_online'] for s in view['objects']['services']):break
                assert time.monotonic()<deadline,view
                time.sleep(.05)
            try:
                for method,size in ((2,64),(2,65536),(1,64),(1,1401)):
                    body=bytes(i%251 for i in range(size))
                    send(app,dict(id=sequence,session=session,command={'Call':dict(service=key,method=method,
                        payload=list(body),timeout_ms=4000,fire_and_forget=False)}))
                    while True:
                        result=recv(app).get('Result',{})
                        if result.get('id')==sequence:break
                    value=result['result']
                    if int(rejected):
                        assert value.get('Err',{}).get('code')=='Transport',(method,size,value)
                        assert 'certificate verify failed' in value['Err']['message'].lower(),value
                    else:
                        assert 'Ok' in value,(method,size,value)
                        assert bytes(value['Ok']['Response']['payload'])==body,(method,size,value)
                    print(json.dumps(dict(method=method,bytes=size,rejected=bool(int(rejected)))),flush=True)
                    sequence+=1
            finally:PEERS[app]['data'].close()
    elif mode=='performance':
        from rr_window import measure,WorkloadError
        from physical_load import FLOW_WARMUP_PACKETS
        from run_vm import fanout_latency, subscribe, receive_events, unsubscribe
        host,local,path,samples,events=args
        with Path(path).open('w',buffering=1) as log:
            def record(**row):log.write(json.dumps(row)+'\n');log.flush();print(json.dumps(row),flush=True)
            for transport in ('udp','tcp'):
                for size in (64,128,256,512,1024,1400,1401,2048,4096,8192,16384,32768,65536):
                    for window in (1,4,16):
                        try: result=measure(host,31672 if transport=='tcp' else 31671,transport=='tcp',size,window,int(samples),flow_warmup_packets=FLOW_WARMUP_PACKETS)
                        except WorkloadError as error:result=dict(failed=True,message=str(error),**error.metrics)
                        record(**dict(result,topic='rr',transport=transport,bytes=size,window=window))
            for size in (64,65536):
                record(topic='fanout_latency',**fanout_latency(host,local,size,min(20,int(events)),16))
            pairs=subscribe(host,local,16)
            try:
                Path(path+'.burst-ready').touch()
                record(topic='fanout_burst',**receive_events(pairs,65536,int(events),max(15,int(events)*.005+5)))
            finally:unsubscribe(host,pairs)
    elif mode=='abnormal':
        import struct
        from rr_window import frame
        from run_vm import receive_echo
        local,host,udp,tcp,sd,stop=args
        udp,tcp,sd=map(int,(udp,tcp,sd));rounds=0
        with socket.socket(type=socket.SOCK_DGRAM) as net:
            net.bind((local,0));net.settimeout(3);net.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20)
            while not Path(stop).exists():
                bad=bytearray(frame(1,1,0,b'',client=0x4422));bad[12]=2
                net.sendto(bad,(host,udp));raw,source=net.recvfrom(256)
                assert source==(host,udp) and raw==bad[:12]+bytes([1,1,0x81,7]),raw.hex()
                net.sendto(bad[:7],(host,udp));net.sendto(bytes.fromhex('ffff8100'),(host,sd))
                with socket.create_connection((host,tcp),timeout=2) as stream:stream.sendall(bad[:7])
                # Leave an incomplete TP, wait past the configured 300 ms expiry,
                # then reuse its exact source/client/session to prove reclamation.
                net.sendto(frame(1,2,0x20,struct.pack('!I',1)+b'x'*1392,0x4422),(host,udp))
                time.sleep(.7)
                body=bytes(i%251 for i in range(65536))
                pieces=[frame(1,2,0x20,struct.pack('!I',off|int(off+1392<len(body)))+body[off:off+1392],0x4422)
                        for off in range(0,len(body),1392)]
                for i in range(0,len(pieces),2):
                    for piece in reversed(pieces[i:i+2]):net.sendto(piece,(host,udp))
                result=receive_echo(net,2,body,0x4422)
                assert result['success'],result
                rounds+=1;print(json.dumps(dict(rounds=rounds,tp_reordered_recovery=True)),flush=True)
                time.sleep(4.3)
    else:raise ValueError(mode)


def main():
    if len(sys.argv)>1 and sys.argv[1]=='_worker':return run_worker(sys.argv[2:])
    parser=argparse.ArgumentParser(description=__doc__);add_hosts(parser)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--topic',choices=('c','e2e','security','performance','udp-load'),required=True)
    parser.add_argument('--samples',type=int,default=1000);parser.add_argument('--events',type=int,default=200)
    parser.add_argument('--repeats',type=int,default=3,help='independent repeats for udp-load')
    parser.add_argument('--overload',action='store_true',help='udp-load: also check a 200 Hz overload and recovery')
    parser.add_argument('--target-100hz',action='store_true',help='udp-load: also measure the 100 Hz fanout optimization target')
    parser.add_argument('--sdk-consumer',nargs='?',const='both',choices=('local','remote','both'),help='udp-load: verify 16-instance fanout through a real SDK consumer on local, remote or both hosts')
    parser.add_argument('--rr-only',action='store_true',help='udp-load: skip event fanout when isolating request/response')
    parser.add_argument('--udp-receive-bytes',type=int,help='udp-load: override provider UDP receive buffer request')
    args=parser.parse_args()
    if not 1<=args.samples<65000 or args.events<1:parser.error('samples 1..64999; events must be positive')
    if args.repeats < 1 or (args.udp_receive_bytes is not None and not 1 <= args.udp_receive_bytes <= 2147483647):
        parser.error('repeats must be positive; UDP receive bytes must be in 1..2147483647')
    if args.topic == 'udp-load' and args.samples < 16:
        parser.error('udp-load needs at least 16 samples to exercise its largest window')
    if args.rr_only and (args.overload or args.target_100hz or args.sdk_consumer):
        parser.error('--rr-only cannot run event fanout options')
    if args.topic != 'udp-load' and (args.overload or args.target_100hz or args.sdk_consumer or args.rr_only or args.udp_receive_bytes is not None or args.repeats != 3):
        parser.error('--repeats, --overload, --target-100hz, --sdk-consumer, --rr-only and --udp-receive-bytes apply to udp-load')
    with Run(args.output) as run:
        nodes=[run.node(h,label,args.packages) for h,label in zip(hosts(args),('local','remote'))]
        for n in nodes:bundle(n)
        if args.topic=='performance':performance_case(run,nodes,args)
        elif args.topic=='udp-load':
            from physical_load import run_load
            run_load(run, nodes, args, worker, wait_success)
        else:{'c':c_case,'e2e':e2e_case,'security':security_case}[args.topic](run,nodes)


if __name__=='__main__':main()
