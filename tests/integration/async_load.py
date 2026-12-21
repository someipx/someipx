#!/usr/bin/env python3
"""Loopback mixed-load measurement with independent peers; no external-stack comparison."""
import argparse
import json
import os
import pathlib
import platform
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from network_smoke import ROOT, exact, request
from async_concurrency import threads
from lifecycle_health import connect as connect_ready
from ipc import PEERS


def resources(pid):
    fields = subprocess.check_output(['ps', '-o', 'rss=,time=', '-p', str(pid)], text=True).split()
    cpu = 0.0
    for part in fields[1].split(':'):
        cpu = cpu * 60 + float(part)
    return dict(rss_kib=int(fields[0]), cpu_seconds=cpu)


def check_resource_bounds(snapshot):
    capacity = snapshot['capacity']
    assert snapshot['applications'] <= capacity['sessions_total_including_internal']
    assert capacity['centralized_calls_bytes_used'] <= capacity['centralized_calls_bytes_limit']
    assert capacity['registry_bytes_used'] <= capacity['registry_bytes_limit']
    c = snapshot['connections']
    assert max(c['tracked_metadata_bytes'], c['fault_metadata_bytes']) <= c['metadata_budget_bytes']
    m = c['metrics']
    assert m['omitted_registrations'] == 0
    assert m['registered_objects'] - m['released_objects'] == c['active_count']


def close_app(stream):
    state = PEERS.get(stream)
    if state and state['data'] is not None:
        state['data'].close()
    stream.close()


def run(args):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(('127.0.0.1', 0)); udp.settimeout(.1)
    listeners = []
    for _ in range(2):
        listener = socket.socket(); listener.bind(('127.0.0.1', 0))
        listener.listen(); listener.settimeout(.1); listeners.append(listener)
    stopped, finished, start = threading.Event(), threading.Event(), threading.Event()
    failures, clients, peers, background, rows, memory = [], [], [], [], [], []
    begin = [0.0]
    activity = dict(malformed_connections=0, slow_peer_reads=0)

    def response(message):
        result = bytearray(message); result[14] = (result[14] & 0x20) | 0x80
        return result

    def datagrams():
        while not stopped.is_set():
            try:
                message, peer = udp.recvfrom(65536); udp.sendto(response(message), peer)
            except socket.timeout: pass
            except OSError: return

    def connection(stream, slow):
        with stream:
            stream.settimeout(5)
            try:
                while not stopped.is_set():
                    if slow: time.sleep(.02)
                    header = exact(stream, 16)
                    message = header + exact(stream, struct.unpack('!I', header[4:8])[0] - 8)
                    if slow: activity['slow_peer_reads'] += 1
                    stream.sendall(response(message))
            except (OSError, EOFError): pass

    def streams(listener, slow):
        while not stopped.is_set():
            try:
                stream, _ = listener.accept(); peers.append(stream)
                worker = threading.Thread(target=connection, args=(stream, slow), daemon=True)
                background.append(worker); worker.start()
            except socket.timeout: pass
            except OSError: return

    for target, values in [(datagrams, ()), (streams, (listeners[0], False)), (streams, (listeners[1], True))]:
        worker = threading.Thread(target=target, args=values, daemon=True)
        background.append(worker); worker.start()
    config = f'''schema_version=1
[[domains]]
name="loopback"
interface="{'lo0' if platform.system() == 'Darwin' else 'lo'}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="loopback"
service_id=4660
instance_id=1
major=1
udp_port={udp.getsockname()[1]}
tcp_port={listeners[0].getsockname()[1]}
[[remote_services.methods]]
id=1
transport="udp"
[[remote_services.methods]]
id=2
transport="tcp"
[[remote_services]]
address="127.0.0.1"
domain="loopback"
service_id=4661
instance_id=1
major=1
tcp_port={listeners[1].getsockname()[1]}
[[remote_services.methods]]
id=1
transport="tcp"
'''
    keys = [dict(domain='loopback', service_id=value, instance_id=1, major=1) for value in (4660, 4661)]
    with tempfile.TemporaryDirectory(prefix='sx-load-') as tmp:
        path = str(pathlib.Path(tmp) / 'sdk.sock'); cfg = pathlib.Path(tmp) / 'config.toml'; cfg.write_text(config)
        with (pathlib.Path(tmp) / 'daemon.log').open('w+') as log:
            process = subprocess.Popen([str(args.daemon), '--log-console', '--socket', path, '--config', str(cfg)], stdout=log, stderr=log)
            def connect(name, key=None):
                stream = connect_ready(path, process); stream.settimeout(10); clients.append(stream)
                session = request(stream, None, 1, {'Attach': {'name': name, 'config': config if key else ''}})['Attached']['session']
                if key: request(stream, session, 2, {'Use': {'service': key}})
                return stream, session

            def load(index, stream, session):
                size, method = (65536, 1) if index in (0, 4) else (64, 2)
                payload = bytes(value % 251 for value in range(size)); samples = []
                try:
                    assert start.wait(10), 'load start deadline'
                    sequence = 3
                    while time.monotonic() < begin[0] + args.duration and not stopped.is_set():
                        sent = time.perf_counter_ns()
                        result = request(stream, session, sequence, {'Call': {'service': keys[index == 4], 'method': method,
                            'payload': payload, 'timeout_ms': 3000, 'fire_and_forget': False}})
                        samples.append((time.perf_counter_ns() - sent) / 1000); sequence += 1
                        assert result['Response']['return_code'] == 0 and bytes(result['Response']['payload']) == payload, result
                    assert samples, 'no completed calls'
                    samples.sort()
                    rows.append(dict(client=index, transport='UDP TP' if index == 0 else 'TCP', slow_receiver=index == 4,
                        payload_bytes=size, samples=len(samples), p50_us=samples[len(samples)//2],
                        p95_us=samples[min(len(samples)-1, int(len(samples)*.95))],
                        p99_us=samples[min(len(samples)-1, int(len(samples)*.99))]))
                except Exception as error:
                    failures.append(f'client {index}: {error!r}'); stopped.set()

            def malformed():
                start.wait(10)
                try:
                    while not finished.is_set() and not stopped.is_set():
                        with socket.socket(socket.AF_UNIX) as bad:
                            bad.settimeout(1); bad.connect(path)
                            bad.sendall(b'FAIL' + struct.pack('!HHII', 2, 0, 1, 1))
                            try: assert bad.recv(1) == b'', 'invalid frame accepted'
                            except ConnectionResetError: pass
                        activity['malformed_connections'] += 1; finished.wait(.005)
                except Exception as error:
                    failures.append('malformed input: ' + repr(error)); stopped.set()

            def sample():
                try:
                    while not finished.wait(.05) and not stopped.is_set(): memory.append(resources(process.pid)['rss_kib'])
                except Exception as error:
                    failures.append('resource sampling: ' + repr(error)); stopped.set()

            try:
                connections = [connect('load-' + str(index), keys[index == 4]) for index in range(5)]
                observer, session = connect('metrics')
                deadline = time.monotonic() + 5; sequence = 2
                while True:
                    before = request(observer, session, sequence, 'Snapshot')['Snapshot']['value']; sequence += 1
                    if before['core_ready'] and before['objects']['services'] and all(item['domain_online'] and item['discovered'] for item in before['objects']['services']): break
                    assert time.monotonic() < deadline, ('initial domain readiness deadline', before)
                    time.sleep(.01)
                baseline = resources(process.pid); baseline_threads = threads(process.pid)
                workers = [threading.Thread(target=load, args=(index, *client), daemon=True) for index, client in enumerate(connections)]
                workers += [threading.Thread(target=malformed, daemon=True), threading.Thread(target=sample, daemon=True)]
                for worker in workers: worker.start()
                begin[0] = time.monotonic(); start.set()
                for worker in workers[:5]: worker.join(timeout=args.duration + 12)
                finished.set()
                for worker in workers[5:]: worker.join(timeout=2)
                elapsed = time.monotonic() - begin[0]
                assert not any(worker.is_alive() for worker in workers), 'load thread deadline'
                assert not failures, failures
                assert activity['malformed_connections'] > 0 and activity['slow_peer_reads'] > 0, activity
                after_load = resources(process.pid)
                loaded = request(observer, session, sequence, 'Snapshot')['Snapshot']['value']; sequence += 1
                for stream, _ in connections: close_app(stream)
                close_app(observer)
                deadline = time.monotonic() + 5
                while True:
                    # Internal service proxies disappear too. Query without attaching
                    # an observer so the expected steady state is exactly zero.
                    ctl = args.daemon.with_name('someipxctl')
                    recovered = json.loads(subprocess.check_output(
                        [ctl, '--socket', path, 'status'], timeout=5))['Ok']['Snapshot']['value']
                    if (recovered['pending_calls'] == 0
                            and recovered['resources'] == 0 and recovered['applications'] == 0): break
                    assert time.monotonic() < deadline, ('cleanup deadline', recovered['objects'])
                    time.sleep(.02)
                for snapshot in (before, loaded, recovered):
                    check_resource_bounds(snapshot)
                report = dict(timestamp_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), os=platform.platform(),
                    machine=platform.machine(), logical_cpus=os.cpu_count(), python=platform.python_version(), daemon=str(args.daemon),
                    workload='1 UDP TP 64 KiB + 3 TCP 64 B + 1 TCP 64 KiB slow receiver; malformed IPC concurrently',
                    network='IPv4 loopback; independent Python peers', requested_seconds=args.duration, elapsed_seconds=elapsed,
                    measurements=sorted(rows, key=lambda row: row['client']), calls_per_second=sum(row['samples'] for row in rows)/elapsed,
                    payload_bytes_per_second=sum(2*row['payload_bytes']*row['samples'] for row in rows)/elapsed,
                    errors=failures, activity=activity, baseline=baseline, after_load=after_load, recovered=resources(process.pid),
                    rss_peak_sampled_kib=max([baseline['rss_kib'], after_load['rss_kib']] + memory), resource_sample_count=len(memory),
                    cpu_percent_interval=100*(after_load['cpu_seconds']-baseline['cpu_seconds'])/elapsed,
                    threads_before=baseline_threads, threads_after=threads(process.pid), snapshots=dict(before=before, loaded=loaded, recovered=recovered),
                    measurement_scope='RTT includes Python IPC codec and peer overhead; CPU from ps cumulative delta; RSS sampled every 50 ms; no external-stack comparison or Q01/Q02/Q03 thresholds')
            except Exception:
                log.flush(); log.seek(0); print(log.read()); raise
            finally:
                stopped.set(); finished.set(); start.set()
                for stream in clients: close_app(stream)
                if process.poll() is None: process.send_signal(signal.SIGINT)
                try: returncode = process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(); raise AssertionError('daemon shutdown deadline')
                udp.close()
                for listener in listeners: listener.close()
                for stream in peers: stream.close()
                for worker in background: worker.join(timeout=2)
            assert returncode == 0, ('daemon shutdown failed', returncode)
            return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--duration', type=float, default=3, help='common load interval in seconds (0.2..3600)')
    parser.add_argument('--daemon', type=pathlib.Path, default=ROOT/'target/release/someipxd')
    args = parser.parse_args()
    if not .2 <= args.duration <= 3600: parser.error('--duration must be between 0.2 and 3600')
    args.daemon = args.daemon.resolve(); report = run(args)
    args.output.parent.mkdir(parents=True, exist_ok=True); args.output.write_text(json.dumps(report, indent=2)+'\n')
    print('PASS mixed load ' + json.dumps(dict(output=str(args.output), activity=report['activity'],
        calls=sum(row['samples'] for row in report['measurements']), errors=report['errors'])))

if __name__ == '__main__': main()
