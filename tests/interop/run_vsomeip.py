#!/usr/bin/env python3
"""Bidirectional public-SDK/vSomeIP communication over a real IPv4 interface."""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/acceptance'))
from two_host import Host, configuration, wait_socket
from verify_capture import analyse

GROUP = '239.255.43.78'
MULTICAST = '239.255.43.79'


def peer_config(ip, provider_ip, provider):
    service = dict(service='0x6a61', instance='0x1', unreliable='30571',
                   reliable=dict(port='30572', **{'enable-magic-cookies': 'false'}),
                   **{'someip-tp': {'service-to-client': ['0x1', '0x8001', '0x8004'],
                                    'client-to-service': ['0x1']}})
    if not provider:
        # vSomeIP requires the remote address here to enable TP transmission.
        # Discovery still gates availability; no client is declared local provider.
        service['unicast'] = provider_ip
    service['events'] = [dict(event=hex(event), is_field=event == 0x8002,
                              is_reliable=event == 0x8003)
                         for event in (0x8001, 0x8002, 0x8003, 0x8004)]
    service['eventgroups'] = [dict(eventgroup='0x1', events=['0x8001', '0x8002']),
                              dict(eventgroup='0x2', events=['0x8003']),
                              dict(eventgroup='0x3', events=['0x8004'], threshold=1,
                                   multicast=dict(address=MULTICAST, port='30573'))]
    return dict(unicast=ip, netmask='255.255.255.0', network='someipx-interop', diagnosis='0x63',
                logging=dict(level='debug', console=True, dlt=False),
                applications=[dict(name='interop', id='0x6311')], routing='interop',
                services=[service], **{'service-discovery': dict(
                    enable=True, multicast=GROUP, port='30490', protocol='udp',
                    initial_delay_min='100', initial_delay_max='100',
                    repetitions_base_delay='150', repetitions_max='2', ttl='7',
                    cyclic_offer_delay='700', request_response_delay='20')})


def wait_file(host, path, process, timeout=20):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError(f'process exited ({process.returncode}) before {path}; see logs')
        check = subprocess.run(host.command(['test', '-f', str(path)]),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if check.returncode == 0:
            return
        time.sleep(.05)
    raise TimeoutError(str(path))


def verify_wire(path, provider, consumer):
    data = analyse(path)
    entries, udp = data['sd'], data['someip_udp']
    checks = {
        'multicast_find': any(e['kind'] == 0 and e['source'] == consumer and e['target'] == GROUP for e in entries),
        'multicast_offer': any(e['kind'] == 1 and e['ttl'] > 0 and e['source'] == provider and e['target'] == GROUP for e in entries),
        'stop_offer': any(e['kind'] == 1 and e['ttl'] == 0 and e['source'] == provider for e in entries),
        'subscribe': all(any(e['kind'] == 6 and e['ttl'] > 0 and e['source'] == consumer and e['group'] == group for e in entries) for group in (1,2,3)),
        'ack': all(any(e['kind'] == 7 and e['ttl'] > 0 and e['source'] == provider and e['group'] == group for e in entries) for group in (1,2,3)),
        'unsubscribe': all(any(e['kind'] == 6 and e['ttl'] == 0 and e['source'] == consumer and e['group'] == group for e in entries) for group in (1,2,3)),
        'tp_request': any(p['source'] == consumer and p['kind'] == 0x20 for p in udp),
        'tp_response': any(p['source'] == provider and p['kind'] == 0xa0 for p in udp),
        'fire_and_forget': any(p['source'] == consumer and p['method'] == 3 and p['kind'] == 1 for p in udp),
        'unicast_tp_event': any(p['source'] == provider and p['target'] == consumer and p['method'] == 0x8001 and p['kind'] == 0x22 for p in udp),
        'multicast_tp_event': any(p['source'] == provider and p['target'] == MULTICAST and p['method'] == 0x8004 and p['kind'] == 0x22 for p in udp),
        'tcp': data['tcp_segments'] > 0,
    }
    if not all(checks.values()):
        raise AssertionError(f'wire checks failed: {checks}')
    return checks


def run_case(args, provider_is_vsomeip, local, remote):
    name = 'vsomeip-provider' if provider_is_vsomeip else 'someipx-provider'
    case = args.output / name
    case.mkdir()
    # A fresh run directory makes markers and PID files unambiguous.
    local_work = case.resolve()
    remote_work = Path(args.remote_root) / 'runs' / args.output.name / name
    remote.run(['mkdir', '-p', str(remote_work)])
    remote.run(['test', '!', '-e', str(remote_work / 'peer.pid')])
    (local_work / 'config.toml').write_text(configuration(local, not provider_is_vsomeip))
    config = json.dumps(peer_config(remote.ip, remote.ip if provider_is_vsomeip else local.ip,
                                   provider_is_vsomeip), indent=2) + '\n'
    (case / 'vsomeip.json').write_text(config)
    remote.write(remote_work / 'vsomeip.json', config)
    resources, streams = [], []
    def start(host, command, pid, log):
        stream = log.open('wb'); streams.append(stream)
        process = host.start(command, pid, stream)
        resources.append((host, process, pid))
        return process
    result = None
    try:
        capture = start(local, ['tcpdump', '-n', '-U', '-i', args.local_interface,
                        '-w', str(case / 'wire.pcap'),
                        'udp port 30490 or udp port 30571 or tcp port 30572 or udp port 30573'],
                        local_work / 'capture.pid', case / 'capture.log')
        time.sleep(.3)
        if capture.poll() is not None:
            raise RuntimeError('tcpdump could not start; see capture.log')
        log_cfg = local_work / 'daemon-log.toml'
        log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{local_work / "daemon.log"}"\n')
        daemon = start(local, [str(ROOT / 'target/debug/someipxd'), '--socket', str(local_work / 'sdk.sock'),
                       '--workers', '2', '--config', str(local_work / 'config.toml'),
                       '--config', str(log_cfg)],
                       local_work / 'daemon.pid', case / 'daemon-console.log')
        wait_socket(local, local_work / 'sdk.sock', daemon)
        roles = {}
        # Consumer first: require discovery over the virtual NIC, including Find.
        for role in ('consumer', 'provider'):
            is_remote = (role == 'provider') == provider_is_vsomeip
            host, work = (remote, remote_work) if is_remote else (local, local_work)
            result_path, stop = work / (role + '-result.json'), work / 'stop'
            pid = work / ('peer.pid' if is_remote else 'app.pid')
            if is_remote:
                command = ['env', 'LD_LIBRARY_PATH=' + args.remote_root + '/install/lib',
                           'VSOMEIP_CONFIGURATION=' + str(remote_work / 'vsomeip.json'),
                           args.remote_root + '/peer-build/vsomeip_peer', role, str(result_path), str(stop)]
            else:
                command = [str(ROOT / 'target/debug/examples/network_acceptance'), role,
                           str(local_work / 'sdk.sock'), str(local_work / 'config.toml'), str(result_path), str(stop), 'full']
            process = start(host, command, pid, case / (role + '.log'))
            roles[role] = host, work, process, pid, result_path, stop
            time.sleep(1 if role == 'consumer' else .1)
        consumer_host, _, consumer_process, _, consumer_result, _ = roles['consumer']
        provider_host, _, provider_process, provider_pid, _, stop = roles['provider']
        wait_file(consumer_host, consumer_result.with_suffix('.ready'), consumer_process)
        # Ensure Main Phase/renewals before suspending every provider SD send.
        time.sleep(2.2)
        provider_host.write(stop.with_suffix('.suspend'), 'quiesce')
        wait_file(provider_host, stop.with_suffix('.quiesced'), provider_process)
        pause_pid = provider_pid if provider_is_vsomeip else local_work / 'daemon.pid'
        provider_host.send_signal(pause_pid, 'SIGSTOP')
        try:
            wait_file(consumer_host, consumer_result.with_suffix('.expired'), consumer_process)
        finally:
            provider_host.send_signal(pause_pid, 'SIGCONT')
            provider_host.run(['rm', '-f', str(stop.with_suffix('.suspend'))])
        if consumer_process.wait(timeout=25) != 0:
            raise RuntimeError('consumer failed; see consumer.log')
        provider_host.write(stop, 'stop')
        if provider_process.wait(timeout=20) != 0:
            raise RuntimeError('provider failed; see provider.log')
        time.sleep(.7)  # Preserve StopOffer in the capture.
        for role, (host, _, _, _, source, _) in roles.items():
            target = case / (role + '-result.json')
            if host.remote:
                host.fetch(source, target)
        counts = json.loads((case / 'provider-result.json').read_text())
        if counts['rr_received'] != 11 or counts['ff_received'] != 1:
            raise AssertionError(counts)
        result = dict(name=name, provider=remote.ip if provider_is_vsomeip else local.ip,
                      consumer=local.ip if provider_is_vsomeip else remote.ip,
                      application=json.loads((case / 'consumer-result.json').read_text()), provider_counts=counts)
    finally:
        for host, process, pid in reversed(resources):
            if process.poll() is None:
                host.stop(pid)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    # Terminate the PID we created, not unrelated applications.
                    host.send_signal(pid, 'SIGTERM')
                    process.wait(timeout=5)
        for stream in streams:
            stream.close()
    result['wire'] = verify_wire(case / 'wire.pcap', result['provider'], result['consumer'])
    (case / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def prepare_peer(args, remote):
    for name in ('vsomeip-multicast-tp.patch', 'vsomeip-subscription-counter.patch'):
        remote.run(['git', '-C', args.remote_root + '/vsomeip', 'apply', '--reverse', '--check',
                    args.remote_root + '/' + name])
        (args.output / name).write_text((Path(__file__).parent / name).read_text())
    # Deploy only the fixture; the upstream stack is built by build_vsomeip.sh.
    for name in ('vsomeip_peer.cpp', 'vsomeip_lifecycle.hpp', 'CMakeLists.txt'):
        remote.write(Path(args.remote_root) / name, (Path(__file__).parent / name).read_text())
    remote.run(['cmake', '-S', args.remote_root, '-B', args.remote_root + '/peer-build',
                '-DCMAKE_PREFIX_PATH=' + args.remote_root + '/install', '-DCMAKE_BUILD_TYPE=Release'],
               timeout=120)
    remote.run(['cmake', '--build', args.remote_root + '/peer-build', '-j', '6'], timeout=600)
    metadata = remote.run(['sh', '-c', 'uname -a; g++ --version | head -1; git -C ' + shlex.quote(args.remote_root + '/vsomeip') + ' describe --tags --always --dirty; ip route'], stdout=subprocess.PIPE)
    (args.output / 'environment.txt').write_bytes(
        (f'local={sys.platform} {args.local_ip} interface={args.local_interface}\n'
         f'remote={args.ssh} {args.remote_ip} root={args.remote_root}\n'
         'stack=vSomeIP 3.8.0 + multicast TP / subscription Counter patches\n').encode() + metadata.stdout)
    if sys.platform == 'darwin':
        with (args.output / 'environment.txt').open('ab') as stream:
            stream.write(subprocess.check_output(['sysctl', 'net.link.ether.inet.maxhold',
                                                 'net.link.ether.inet.maxhold_total', 'net.link.ether.inet.max_age']))
    for name in ('vsomeip-unit-test.log', 'vsomeip-counter-unit-test.log'):
        remote.fetch(Path(args.remote_root) / name, args.output / name)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ssh', required=True)
    parser.add_argument('--remote-root', required=True)
    parser.add_argument('--local-ip', default='192.168.64.1')
    parser.add_argument('--remote-ip', default='192.168.64.2')
    parser.add_argument('--local-interface', default='bridge100')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    local = Host(ROOT, args.local_ip, args.local_interface)
    remote = Host(args.remote_root, args.remote_ip, 'enp0s1', args.ssh)
    prepare_peer(args, remote)
    results = []
    try:
        for provider_is_vsomeip in (True, False):
            results.append(run_case(args, provider_is_vsomeip, local, remote))
    except Exception as error:
        (args.output / 'failure.json').write_text(json.dumps(dict(type=type(error).__name__, message=str(error)), indent=2) + '\n')
        raise
    finally:
        (args.output / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
