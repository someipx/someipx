#!/usr/bin/env python3
"""Independent shutdown peer: readiness, pending terminals, StopOffer/StopSubscribe, logs."""
from log_record import parse_record
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import time
from discovery_smoke import entry, option, packet, reserve_udp
from ipc import recv, send
from network_smoke import ROOT, request

KEY = dict(domain='loopback', service_id=4660, instance_id=1, major=1)


def connect(path, process):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        assert process.poll() is None, 'daemon exited before IPC ready'
        app = socket.socket(socket.AF_UNIX)
        app.settimeout(5)
        try:
            app.connect(path)
            return app
        except (FileNotFoundError, ConnectionRefusedError):
            app.close()
            time.sleep(.01)
    raise AssertionError('IPC startup deadline')


def ready(app, session, sequence):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        value = request(app, session, sequence, 'Snapshot')['Snapshot']['value']
        sequence += 1
        if value['core_ready']:
            assert value['alive'] and not value['stopping']
            tasks = value['health']['tasks']
            assert len(tasks) == 14, tasks  # two reactors x six tasks + monitor/configuration
            assert all(task['state'] == 'running' and not task['stale'] for task in tasks)
            return sequence
        time.sleep(.01)
    raise AssertionError('critical task readiness deadline')


def run(provider):
    group = '239.255.43.12'
    control, data = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(('127.0.0.1', 0))
    data.bind(('127.0.0.1', 0))
    control.settimeout(.2)
    sdlease, sdport = reserve_udp()
    datalease, dataport = reserve_udp()
    sdlease.close()
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    peer.bind((group, sdport))
    peer.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton('127.0.0.1'))
    peer.settimeout(5)
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="loopback"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sdport}
target="{group}:{sdport}"
[domains.discovery.offer]
cyclic_offer_ms=100
[[services]]
domain="loopback"
service_id=4660
instance_id=1
major=1
udp_port={dataport}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
    if provider:
        config += '[[services.methods]]\nid=1\ntransport="udp"\n'
    with tempfile.TemporaryDirectory(prefix='sx-lifecycle-') as directory:
        path = str(pathlib.Path(directory) / 'ipc')
        log_path = pathlib.Path(directory) / 'daemon.log'
        log_cfg = pathlib.Path(directory) / 'daemon-log.toml'
        log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{log_path}"\n')
        process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--socket', path,
                                    '--workers', '2', '--config', str(log_cfg)])
        apps = []
        try:
            app = connect(path, process)
            apps.append(app)
            datalease.close()
            session = request(app, None, 1, {'Attach': {'name': 'provider' if provider else 'consumer', 'config': config}})['Attached']['session']
            sequence = ready(app, session, 2)
            if provider:
                request(app, session, sequence, {'RegisterMethod': {'service': KEY, 'method': 1}})
                request(app, session, sequence + 1, {'Provide': {'service': KEY}})
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    message, _ = peer.recvfrom(2048)
                    if message[24] == 1 and message[33:36] != b'\0\0\0':
                        break
                else:
                    raise AssertionError('missing Offer')
                caller = connect(path, process)
                apps.append(caller)
                caller_session = request(caller, None, 1, {'Attach': {'name': 'caller', 'config': config}})['Attached']['session']
                request(caller, caller_session, 2, {'Use': {'service': KEY}})
                send(caller, {'id': 3, 'session': caller_session, 'command': {'Call': {
                    'service': KEY, 'method': 1, 'payload': list(b'PRIVATE_BUSINESS_SAMPLE'),
                    'timeout_ms': 60000, 'fire_and_forget': False}}})
                while 'Invocation' not in recv(app).get('Event', {}):
                    pass
            else:
                request(app, session, sequence, {'Use': {'service': KEY}})
                request(app, session, sequence + 1, {'Subscribe': {'service': KEY, 'events': [32769]}})
                deadline, seq = time.monotonic() + 5, 1
                while time.monotonic() < deadline:
                    control.sendto(packet(entry(1, count=1), option(data.getsockname()[1]), seq), ('127.0.0.1', sdport))
                    seq += 1
                    try:
                        message, address = control.recvfrom(2048)
                        if message[24] == 6:
                            ack = bytearray(message[24:40])
                            ack[0], ack[3] = 7, 0
                            control.sendto(packet(bytes(ack), session=seq), address)
                            break
                    except socket.timeout:
                        pass
                else:
                    raise AssertionError('missing Subscribe')
            started = time.monotonic()
            process.send_signal(signal.SIGINT)
            if provider:
                terminal = closed = False
                while not (terminal and closed):
                    message = recv(caller)
                    if message.get('Result', {}).get('id') == 3:
                        assert not terminal, 'duplicate pending terminal'
                        assert message['Result']['result']['Err']['code'] == 'Disconnected', message
                        terminal = True
                    closed |= 'Closed' in message.get('Event', {})
                source = peer
                kind = 1
            else:
                source, kind = control, 6
                source.settimeout(5)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                message, _ = source.recvfrom(2048)
                if message[24] == kind and message[33:36] == b'\0\0\0':
                    break
            else:
                raise AssertionError('missing SD stop packet')
            assert process.wait(timeout=8) == 0
            assert time.monotonic() - started < 8
            assert not os.path.exists(path)
            records = [parse_record(line) for line in log_path.read_text().splitlines()]
            texts = [record['text'] for record in records]
            assert any('shutdown started' in text for text in texts)
            assert any('stop_offer_and_subscriptions_flushed=true' in text for text in texts)
            assert texts[-1] == 'daemon stopped resources_released=true', texts[-5:]
            assert 'PRIVATE_BUSINESS_SAMPLE' not in log_path.read_text()
            assert not any('deadline exceeded' in text or 'critical task exited' in text for text in texts), texts
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            for app in apps:
                app.close()
            for sock in [peer, control, data, datalease]:
                sock.close()


if __name__ == '__main__':
    run(True)
    run(False)
    print('PASS: critical task readiness; pending shutdown terminal; StopOffer; StopSubscribe; bounded exit; log barrier and payload redaction')
