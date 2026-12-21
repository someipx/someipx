#!/usr/bin/env python3
"""Run real multicast SD and public Application communication on two physical hosts.

No SSH tunnels, UDP relays, static remote routes or firewall changes are made.
SSH is used only to deploy/start/stop processes and collect their evidence.
"""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time

GROUP = '239.255.43.78'
SD_PORT = 30490
UDP_PORT = 30571
TCP_PORT = 30572
SERVICE_ID = 0x6A61


class Host:
    def __init__(self, root, ip, interface, ssh=None, hostname=None):
        self.root, self.ip, self.interface = str(root), ip, interface
        self.ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                    '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=6']
        if hostname:
            self.ssh += ['-o', 'Hostname=' + hostname]
        self.ssh += [ssh] if ssh else []
        self.remote = ssh is not None

    def command(self, args):
        return self.ssh + [shlex.join(args)] if self.remote else args

    def run(self, args, **kwargs):
        kwargs.setdefault('timeout', 30)
        return subprocess.run(self.command(args), check=True, **kwargs)

    def write(self, path, data):
        code = ('import os,pathlib,sys,tempfile; p=pathlib.Path(sys.argv[1]); '
                'p.parent.mkdir(parents=True,exist_ok=True); '
                'f=tempfile.NamedTemporaryFile(dir=p.parent,delete=False); '
                'f.write(sys.stdin.buffer.read()); f.close(); os.replace(f.name,p)')
        self.run(['python3', '-c', code, str(path)], input=data.encode())

    def fetch(self, path, destination):
        with destination.open('wb') as stream:
            self.run(['cat', str(path)], stdout=stream, timeout=300)

    def start(self, args, pid, log, sudo=False, stdin=None):
        launch = 'echo $$ > ' + shlex.quote(str(pid)) + '; exec ' + shlex.join(args)
        command = ['sh', '-c', launch]
        if sudo:
            command = ['sudo', '-n'] + command
        return subprocess.Popen(self.command(command), stdout=log, stderr=log, stdin=stdin)

    def send_signal(self, pid, name, sudo=False):
        code = ('import os,signal,sys\n'
                'try: os.kill(int(open(sys.argv[1]).read()),getattr(signal,sys.argv[2]))\n'
                'except ProcessLookupError: pass\n')
        args = ['python3', '-c', code, str(pid), name]
        self.run((['sudo', '-n'] if sudo else []) + args)

    def stop(self, pid, sudo=False):
        self.send_signal(pid, 'SIGCONT', sudo)
        self.send_signal(pid, 'SIGINT', sudo)

    def finish(self, process, pid, sudo=False):
        if process.poll() is None or (self.remote and process.returncode == 255):
            self.stop(pid, sudo)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                # Killing the SSH client alone leaves the remote daemon alive.
                self.send_signal(pid, 'SIGKILL', sudo)
                process.wait(timeout=10)


def configuration(host, provider):
    # Deliberately non-default TTLs, and service Offer timing overrides domain timing.
    ttl = 7 if provider else 11
    config = f'''schema_version=1
[[domains]]
name="physical"
interface="{host.interface}"
address="{host.ip}"
[domains.discovery]
local_port={SD_PORT}
target="{GROUP}:{SD_PORT}"
[domains.discovery.find]
initial_delay_min_ms=100
initial_delay_max_ms=100
repetition_base_ms=120
repetitions=2
[domains.discovery.offer]
cyclic_offer_ms=400
request_response_min_ms=20
request_response_max_ms=20
[domains.discovery.subscription]
request_response_min_ms=20
request_response_max_ms=20
retry_delay_ms=350
retry_max=5
[[services]]
domain="physical"
service_id={SERVICE_ID}
instance_id=1
major=1
udp_port={UDP_PORT}
tcp_port={TCP_PORT}
ttl_seconds={ttl}
groups=[1,2,3]
[services.offer_timing]
initial_delay_min_ms=200
initial_delay_max_ms=200
repetition_base_ms=150
repetitions=2
cyclic_offer_ms=700
request_response_min_ms=20
request_response_max_ms=20
'''
    for method, transport in [(1,'udp'),(2,'tcp'),(3,'udp'),(4,'udp'),(5,'udp')]:
        config += f'[[services.methods]]\nid={method}\ntransport="{transport}"\n'
        if method == 3:
            config += 'fire_and_forget=true\n'
    config += '[[services.multicast_groups]]\ngroup=3\nendpoint="239.255.43.79:30573"\nthreshold=1\n'
    for event, transport, group in [(0x8001,'udp',1),(0x8002,'udp',1),(0x8003,'tcp',2),(0x8004,'udp',3)]:
        config += f'[[services.events]]\nid={event}\ntransport="{transport}"\ngroups=[{group}]\n'
    return config + '[[services.fields]]\nname="value"\ngetter=4\nsetter=5\nnotifier=32770\n'


def wait_socket(host, path, process):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError('daemon exited before IPC ready')
        result = subprocess.run(host.command(['test', '-S', str(path)]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            return
        time.sleep(.05)
    raise TimeoutError('IPC socket startup')


def run_case(name, provider, consumer, output, scenario, *, packages=False, capture=True):
    daemon_path = "bin/someipxd" if packages else "target/debug/someipxd"
    app_path = ("rust/target/release/examples/" if packages else "target/debug/examples/") + "network_acceptance"
    case = output / name
    case.mkdir()
    resources = []
    handles = []
    details = {}
    try:
        for role, host in [('provider',provider),('consumer',consumer)]:
            work = Path(host.run(['mktemp','-d','/tmp/sx-two-host-XXXXXX'], capture_output=True,
                                 text=True).stdout.strip())
            host.write(work / 'config.toml', configuration(host, role == 'provider'))
            host.write(work/'logging/someipx/logging.toml',
                       f'[logging]\ndirectory="{work}/logs"\nmax_file_bytes=1048576\nkeep_files=2\n')
            paths = {key: work / key for key in ['sdk.sock','daemon.pid','app.pid','capture.pid','stop','result.json','wire.pcap','daemon.log']}
            details[role] = (host, paths, work)
            (case / (role + '.toml')).write_text(configuration(host, role == 'provider'))
            if capture:
                capture_log = open(case / (role + '-capture.log'),'wb'); handles.append(capture_log)
                capture_args = ['tcpdump','-n','-U','-i',host.interface,'-w',str(paths['wire.pcap']),
                                f'(host {provider.ip} or host {consumer.ip} or host {GROUP}) and (udp port {SD_PORT} or udp port {UDP_PORT} or tcp port {TCP_PORT} or udp port 30573)']
                recorder = host.start(capture_args, paths['capture.pid'], capture_log, sudo=host.remote)
                resources.append((host,recorder,paths['capture.pid'],host.remote))
            log = open(case / (role + '-daemon-console.log'),'wb'); handles.append(log)
            daemon = host.start([str(Path(host.root)/daemon_path),'--socket',str(paths['sdk.sock']),'--workers','2','--config',str(work/'config.toml'),'--log-file',str(paths['daemon.log'])], paths['daemon.pid'],log)
            resources.append((host,daemon,paths['daemon.pid'],False))
            wait_socket(host,paths['sdk.sock'],daemon)
        # Both daemon configurations have joined SD before the first Find.
        time.sleep(.3)
        # Consumer starts first so the capture proves multicast Find, not only passive Offer reception.
        host, paths, work = details['consumer']
        log = open(case / 'consumer-application.log','wb'); handles.append(log)
        app_args = [str(Path(host.root)/app_path),'consumer',str(paths['sdk.sock']),str(work/'config.toml'),str(paths['result.json']),str(paths['stop']),scenario]
        consumer_app = host.start(['env','XDG_CONFIG_HOME='+str(work/'logging'),*app_args],paths['app.pid'],log)
        resources.append((host,consumer_app,paths['app.pid'],False))
        time.sleep(1.2)
        host, paths, work = details['provider']
        log = open(case / 'provider-application.log','wb'); handles.append(log)
        app_args = [str(Path(host.root)/app_path),'provider',str(paths['sdk.sock']),str(work/'config.toml'),str(paths['result.json']),str(paths['stop']),scenario]
        provider_app = host.start(['env','XDG_CONFIG_HOME='+str(work/'logging'),*app_args],paths['app.pid'],log)
        resources.append((host,provider_app,paths['app.pid'],False))
        consumer_host, consumer_paths, _ = details['consumer']
        def wait_marker(suffix):
            until=time.monotonic()+25
            marker=consumer_paths['result.json'].with_suffix(suffix)
            while time.monotonic()<until:
                assert consumer_app.poll() is None,'consumer exited before lease milestone'
                found=subprocess.run(consumer_host.command(['test','-f',str(marker)]),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                if found.returncode==0:return
                time.sleep(.05)
            raise TimeoutError('missing consumer lease milestone '+suffix)
        wait_marker('.ready')
        time.sleep(2.2)  # Capture Main-phase Offer cycles before stopping all sends.
        suspended=paths['stop'].with_suffix('.suspend')
        quiesced=paths['stop'].with_suffix('.quiesced')
        host.write(suspended,'quiesce application submissions')
        until=time.monotonic()+10
        while True:
            found=subprocess.run(host.command(['test','-f',str(quiesced)]),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if found.returncode==0:break
            assert provider_app.poll() is None,'provider exited before quiescence'
            if time.monotonic()>=until:raise TimeoutError('provider did not quiesce')
            time.sleep(.05)
        expired = consumer_paths['result.json'].with_suffix('.expired')
        consumer_host.run(['test','!','-e',str(expired)])
        host.send_signal(paths['daemon.pid'],'SIGSTOP')
        try:
            wait_marker('.expired')
        finally:
            host.send_signal(paths['daemon.pid'],'SIGCONT')
            host.run(['rm','-f',str(suspended)])
        assert consumer_app.wait(timeout=25) == 0, 'consumer failed; see application/daemon logs'
        host.write(paths['stop'],'stop')
        assert provider_app.wait(timeout=20) == 0, 'provider failed'
        time.sleep(1)
        for role, (host, paths, work) in details.items():
            host.fetch(paths['result.json'],case/(role+'-result.json'))
        summary=json.loads((case/'consumer-result.json').read_text())
        received=json.loads((case/'provider-result.json').read_text())
        assert received['rr_received']==(1 if scenario=='lifecycle' else 11) and received['ff_received']==(0 if scenario=='lifecycle' else 1),received
        return {'name':name,'provider_ip':provider.ip,'consumer_ip':consumer.ip,'packet_capture':capture,
                'application':summary,'provider_counts':received}
    finally:
        completed = sys.exc_info()[0] is None
        cleanup_errors = []
        for host,process,pid,sudo in reversed(resources):
            try:
                host.finish(process, pid, sudo)
            except Exception as error:
                cleanup_errors.append(str(error))
        for handle in handles:handle.close()
        for role,(host,paths,work) in details.items():
            files = [('daemon.log', role+'-daemon.log')]
            if capture:
                files.append(('wire.pcap', role+'.pcap'))
            for field,target in files:
                try:host.fetch(paths[field],case/target)
                except subprocess.CalledProcessError:
                    if completed:
                        cleanup_errors.append(f'{role}: missing {field}')
            try:
                with (case/(role+'-sdk-logs.tar')).open('wb') as stream:
                    host.run(['tar','cf','-','-C',str(work),'logs'],stdout=stream)
            except subprocess.CalledProcessError:
                if completed:
                    cleanup_errors.append(f'{role}: missing SDK logs')
            try:
                host.run(['rm', '-r', str(work)])
            except Exception as error:
                cleanup_errors.append(str(error))
        if cleanup_errors:
            (case/'cleanup-errors.json').write_text(json.dumps(cleanup_errors,indent=2)+'\n')
            if completed:
                raise RuntimeError('test process or temporary-file cleanup failed')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--ssh',required=True)
    parser.add_argument('--ssh-hostname', help='override the remote SSH alias address')
    parser.add_argument('--local-ssh', help='run the first endpoint on this SSH host instead of the controller')
    parser.add_argument('--local-root', default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument('--packages', action='store_true', help='both roots are extracted SDKs with the network_acceptance release example')
    parser.add_argument('--no-capture', action='store_true', help='run application checks only; do not start tcpdump')
    parser.add_argument('--remote-root',required=True)
    parser.add_argument('--local-ip',required=True)
    parser.add_argument('--remote-ip',required=True)
    parser.add_argument('--local-interface',default='en0')
    parser.add_argument('--remote-interface',default='eth0')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--scenario',choices=['full','lifecycle'],default='full')
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    local=Host(args.local_root,args.local_ip,args.local_interface,args.local_ssh)
    remote=Host(args.remote_root,args.remote_ip,args.remote_interface,args.ssh,args.ssh_hostname)
    summary=[]
    try:
        cases = [('remote-provider' if args.local_ssh else 'linux-provider',remote,local),
                 ('local-provider' if args.local_ssh else 'mac-provider',local,remote)]
        for name,provider,consumer in cases:
            summary.append(run_case(name,provider,consumer,args.output,args.scenario,
                                    packages=args.packages,capture=not args.no_capture))
            if not args.no_capture:
                from verify_capture import verify
                verify(args.output/name,provider.ip,consumer.ip)
    except Exception as error:
        (args.output/'failure.json').write_text(json.dumps({'status':'failed','error_type':type(error).__name__,'message':str(error)},indent=2)+'\n')
        raise
    finally:
        (args.output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2),flush=True)


if __name__=='__main__':main()
