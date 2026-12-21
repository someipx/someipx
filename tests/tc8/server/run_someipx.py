#!/usr/bin/env python3
"""Run the independent TC8 Tester against a public-SDK someipx server fixture."""
import argparse
import json
from pathlib import Path
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def configuration(server_ip='127.0.0.1', tester_ip='127.0.0.2', interface=None, find_without_unicast_flag=None, someip_receive_return_code=None):
    interface = interface or ('lo0' if sys.platform == 'darwin' else 'lo')
    config = json.loads((HERE / 'parameters.json').read_text())
    config['assessment'].update(find_response_mode='half_cycle_multicast',
                                find_without_unicast_flag=find_without_unicast_flag or 'multicast_reply',
                                someip_receive_return_code=someip_receive_return_code or 'low_6_bits')
    values = {
        'DIface-0': interface, 'DIface-n': interface,
        'CLIENT-1': 'local-tester', 'BUSY-WAIT': True, 'LAZY-WAIT': False,
        'CLIENT1-IP-ADDR': tester_ip, 'SERVER1-IP-ADDR': server_ip,
        'SOME_IP_MULTICAST_IP_ADDR': '239.255.43.80', 'CLIENT1-UDP-PORT': 30500,
        'CLIENT1-CURR-REQUEST-ID': 0x11110001,
        'SERVICE-ID-1': 0x1234, 'SERVICE-ID-2': 0x2345,
        'SERVICE-ID-1-INSTANCE-ID': 1, 'SERVICE-ID-1-INST-1': 1,
        'SERVICE-ID-2-INSTANCE-ID': 1,
        'SERVICE-ID-1-MAJ-VER': 1, 'SERVICE-ID-2-MAJ-VER': 1,
        'SERVICE-ID-1-INTF-VER-MAJ': 1, 'SERVICE-ID-2-INTF-VER-MAJ': 1,
        'SERVICE-ID-1-MINOR-VER': 0, 'SERVICE-ID-1-TTL': 3,
        'SERVICE-ID-1-UDP-PORT': 30501, 'SERVICE-ID-2-TRANSPORT-PORT': 30503,
        'SERVICE-ID-1-REP-BASE-INTV': .2, 'SERVICE-ID-1-CYCLE-INTV': 2,
        'SERVICE-ID-1-TOTAL-REP-INTV': 1.4,
        'SERVICE-ID-1-INITIAL-WAIT-TIME': .1, 'SERVICE-ID-2-INITIAL-WAIT-TIME': .1,
        'EVENT-GROUP-ID-1-SI-1': 10, 'EVENT-GROUP-ID-1-SI-2': 11,
        'EVENT-GROUP-ID-2': 12,
        'EVENT-GROUP-ID-1-SI-1-MulticastAddr': '239.255.43.81',
        'EVENT-ID-1-EG-ID-1': 0x8001, 'EVENT-ID-1-EG-ID-2': 0x8003,
        'EVENT-ID-2-EG-ID-1': 0x8002, 'EVENT-ID-2-EG-ID-2': 0x8004,
        'EVENT-ID-2-EG-ID-1-CYCLIC-TIME': .1,
        'METHOD-ID-1-SI-1': 1, 'METHOD-ID-1-SI-2': 2,
        'METHOD-ID-GET-SI-1': 3, 'METHOD-ID-2-SI-1': 4,
        'METHOD-ID-FIRE-FORGET-SI-1': 5,
        'METHOD-ID-GET-SI-1-RESP-PAYLOAD-SERIALIZED': 'aabb',
        'METHOD-ID-2-SI-1-RESP-SERIALIZED': 'ccdd',
        'METHOD-ID-1-SI-1-REQUEST-SERIALIZED': '0102',
        'METHOD-ID-1-SI-2-REQUEST-SERIALIZED': '0304',
        'METHOD-ID-2-SI-1-REQUEST-SERIALIZED': 'ccdd',
        'METHOD-ID-FIRE-FORGET-SI-1-REQUEST-SERIALIZED': '0506',
        'DUT Supports Multiple Service Instances Setting': True,
        'DUT Supports Error Messages Setting': True,
        'Server Interface Specification XMLSetting': str(HERE / 'someipx_service.xml'),
    }
    for key, value in values.items():
        config['parameters'][key]['value'] = value
    config['network']['multicast_groups'] = [dict(address='239.255.43.81', port=30501)]
    return config


def service_config(case, server_ip='127.0.0.1', interface=None, find_without_unicast_flag=None, someip_receive_return_code=None):
    interface = interface or ('lo0' if sys.platform == 'darwin' else 'lo')
    overrides = []
    if find_without_unicast_flag is not None:
        overrides.append(f'find_without_unicast_flag="{find_without_unicast_flag}"')
    if someip_receive_return_code is not None:
        overrides.append(f'someip_receive_return_code="{someip_receive_return_code}"')
    protocol = '[domains.protocol]\n' + '\n'.join(overrides) + '\n' if overrides else ''
    text = f'''schema_version=1
[[domains]]
name="tc8"
interface="{interface}"
address="{server_ip}"
{protocol}[domains.discovery]
local_port=30490
target="239.255.43.80:30490"
[domains.discovery.offer]
initial_delay_min_ms=100
initial_delay_max_ms=100
repetition_base_ms=200
repetitions=3
cyclic_offer_ms=2000
request_response_min_ms=10
request_response_max_ms=10
'''
    for sid in (0x1234, 0x2345):
        transport = 'tcp' if (case == 'SOMEIPSRV_RPC_17' or
                              (sid == 0x2345 and case != 'SOMEIPSRV_RPC_13')) else 'udp'
        base = 30501 if sid == 0x1234 or case == 'SOMEIPSRV_RPC_13' else 30503
        group = 10 if sid == 0x1234 else 11
        notifier = 0x8001 if sid == 0x1234 else 0x8003
        for instance in (1, 2):
            port = base + (instance - 1) * 10
            text += f'''[[services]]
domain="tc8"
service_id={sid}
instance_id={instance}
major=1
{transport}_port={port}
ttl_seconds=3
groups=[{group},12]
'''
            if transport == 'udp':
                text += f'''[[services.multicast_groups]]
group={group}
endpoint="239.255.43.81:{port}"
threshold=1
'''
            methods = [(1, False), (3, False), (4, False), (5, True)] if sid == 0x1234 else [(2, False), (3, False), (4, False)]
            for method, ff in methods:
                text += f'[[services.methods]]\nid={method}\ntransport="{transport}"\nfire_and_forget={str(ff).lower()}\n'
            for event in (notifier, notifier + 1):
                text += f'[[services.events]]\nid={event}\ntransport="{transport}"\ngroups=[{group},12]\n'
            text += f'[[services.fields]]\nname="value"\ngetter=3\nsetter=4\nnotifier={notifier}\n'
    return text


class DUT:
    def __init__(self, work, out, server_ip, interface, find_without_unicast_flag, someip_receive_return_code):
        self.work, self.out = work, out
        self.server_ip, self.interface = server_ip, interface
        self.find_without_unicast_flag = find_without_unicast_flag
        self.someip_receive_return_code = someip_receive_return_code
        self.daemon = None
        self.apps = {}
        self.logs = []
        self.daemon_number = 0
        self.socket_path = None

    def spawn(self, command, log):
        stream = log.open('w')
        self.logs.append(stream)
        return subprocess.Popen(command, stdout=stream, stderr=stream)

    def execute(self, request):
        sid = request['service_id']
        case = request['case_id']
        directory = self.out / case
        directory.mkdir(exist_ok=True)
        if request['command'] == 'start':
            if sid in self.apps:
                raise ValueError('Service already started')
            if self.daemon is None:
                self.daemon_number += 1
                self.socket_path = self.work / f'ipc-{self.daemon_number}'
                self.daemon = self.spawn([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', str(self.socket_path)], directory / 'daemon.log')
                deadline = time.monotonic() + 5
                while True:
                    if self.daemon.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Daemon did not start; see daemon.log')
                    with socket.socket(socket.AF_UNIX) as probe:
                        try:
                            probe.connect(str(self.socket_path))
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            time.sleep(.01)
            path = directory / 'server.toml'
            path.write_text(service_config(case, self.server_ip, self.interface, self.find_without_unicast_flag, self.someip_receive_return_code))
            stop = self.work / f'stop-{sid}'
            stop.unlink(missing_ok=True)
            log = (directory / f'app-{sid}.log').open('w')
            self.logs.append(log)
            app = subprocess.Popen([str(ROOT / 'target/debug/examples/tc8_server'), str(self.socket_path), str(path), str(sid), str(request['instances']), str(stop)], stdout=subprocess.PIPE, stderr=log, text=True)
            self.apps[sid] = (app, stop)
            if not select.select([app.stdout], [], [], 5)[0] or app.stdout.readline().strip() != 'READY':
                raise RuntimeError('SDK application did not start; see app log')
        else:
            app, stop = self.apps[sid]
            stop.touch()
            code = app.wait(timeout=5)
            del self.apps[sid]
            app.stdout.close()
            if code:
                raise RuntimeError(f'SDK application exited with {code}')
            if not self.apps:
                self.daemon.terminate()
                self.daemon.wait(timeout=5)
                self.daemon = None
                for stream in self.logs:
                    stream.close()
                self.logs.clear()
        return 'someipx SDK service ' + request['command'] + ' completed'

    def close(self):
        for app, stop in self.apps.values():
            stop.touch()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.terminate()
                app.wait(timeout=5)
            app.stdout.close()
        if self.daemon is not None:
            self.daemon.terminate()
            self.daemon.wait(timeout=5)
        for stream in self.logs:
            stream.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--tester-ssh', help='SSH destination running the independent Tester')
    parser.add_argument('--server-ip', default='127.0.0.1')
    parser.add_argument('--tester-ip', default='127.0.0.2')
    parser.add_argument('--interface', help='DUT network interface, e.g. bridge100')
    parser.add_argument('--find-without-unicast-flag', choices=('ignore', 'multicast_reply'))
    parser.add_argument('--someip-receive-return-code', choices=('full_byte', 'low_6_bits'))
    parser.add_argument('--control', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.control:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(args.control))
            # Explicit framing avoids relying on SSH stream-local half-close
            # propagation to delimit a request or finish the forwarding channel.
            client.sendall(sys.stdin.buffer.read().rstrip(b'\n') + b'\n')
            with client.makefile('rb') as stream:
                response = json.loads(stream.readline())
        if 'error' in response:
            print(response['error'], file=sys.stderr)
            return 1
        print(response['ok'])
        return 0
    if args.output_dir is None:
        parser.error('--output-dir is required')
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='sxtc8-') as temp:
        work = Path(temp)
        dut = DUT(work, out, args.server_ip, args.interface, args.find_without_unicast_flag, args.someip_receive_return_code)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(work / 'control'))
        listener.listen()
        listener.settimeout(.2)
        done = threading.Event()
        def serve():
            while not done.is_set():
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                with client:
                    client.settimeout(5)
                    try:
                        with client.makefile('rb') as stream:
                            request = json.loads(stream.readline())
                        response = dict(ok=dut.execute(request))
                    except Exception as error:
                        response = dict(error=str(error))
                    try:
                        client.sendall(json.dumps(response).encode() + b'\n')
                    except (BrokenPipeError, ConnectionResetError):
                        # A timed-out caller may disconnect; keep serving the
                        # following Stop request so it can clean up the DUT.
                        print('Control caller disconnected before receiving its result', file=sys.stderr)
        thread = threading.Thread(target=serve)
        thread.start()
        config = configuration(args.server_ip, args.tester_ip, args.interface, args.find_without_unicast_flag, args.someip_receive_return_code)
        config['control']['command'] = [sys.executable, str(Path(__file__).resolve()), '--control', str(work / 'control')]
        (out / 'parameters.json').write_text(json.dumps(config, indent=2) + '\n')
        command = [sys.executable, str(HERE / 'tester.py'), 'run', '--config', str(out / 'parameters.json'), '--output', str(out / 'results.json')]
        for case in args.case:
            command += ['--case', case]
        try:
            if args.tester_ssh:
                destination = args.tester_ssh
                remote = subprocess.check_output(
                    ['ssh', '-o', 'BatchMode=yes', destination, 'mktemp -d /tmp/someipx-tc8-XXXXXXXX'],
                    text=True).strip()
                subprocess.run(['ssh', destination, shlex.join(['mkdir', remote + '/output', remote + '/server'])], check=True)
                files = [str(path) for pattern in ('*.py', 'parameters.json', 'server_cases.json', 'someipx_service.xml')
                         for path in HERE.glob(pattern)]
                subprocess.run(['scp', '-q', *files, destination + ':' + remote + '/server/'], check=True)
                subprocess.run(['scp', '-q', str(HERE.parent / 'wire.py'), destination + ':' + remote + '/'], check=True)
                config['control']['command'] = ['python3', remote + '/server/run_someipx.py', '--control', remote + '/control']
                config['parameters']['Server Interface Specification XMLSetting']['value'] = remote + '/server/someipx_service.xml'
                (out / 'parameters.json').write_text(json.dumps(config, indent=2) + '\n')
                subprocess.run(['scp', '-q', str(out / 'parameters.json'), destination + ':' + remote + '/run-parameters.json'], check=True)
                remote_command = ['python3', remote + '/server/tester.py', 'run', '--config', remote + '/run-parameters.json', '--output', remote + '/output/results.json']
                for case in args.case:
                    remote_command += ['--case', case]
                (out / 'remote-directory.txt').write_text(remote + '\n')
                with (out / 'tester.log').open('w') as log:
                    code = subprocess.call(['ssh', '-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes',
                                            '-R', remote + '/control:' + str(work / 'control'),
                                            destination, shlex.join(remote_command)], stdout=log, stderr=log)
                subprocess.run(['scp', '-q', destination + ':' + remote + '/output/results.json', str(out / 'results.json')], check=True)
                return code
            return subprocess.call(command)
        finally:
            done.set()
            thread.join()
            listener.close()
            dut.close()


if __name__ == '__main__':
    sys.exit(main())
