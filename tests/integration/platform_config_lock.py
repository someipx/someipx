#!/usr/bin/env python3
"""Verify configurable UDS socket mode and --lock-platform-config boundary."""
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import time

from ipc import recv, send
from lifecycle_health import connect, ready
from network_smoke import ROOT, request


def pick_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_socket(path, proc):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f'someipxd exited early with code {proc.returncode}')
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f'socket {path} did not appear')


def main():
    daemon = str(ROOT / 'target/debug/someipxd')
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    with tempfile.TemporaryDirectory(prefix='sx-lock-') as directory:
        sock = str(pathlib.Path(directory) / 'd.sock')
        # Invalid --socket-mode values must fail before binding the socket.
        for bad_mode in ['0000', '0400', '0888', '4777', 'abc']:
            res = subprocess.run(
                [daemon, '--socket', sock, '--socket-mode', bad_mode],
                capture_output=True, text=True, timeout=5,
            )
            assert res.returncode != 0, f'expected failure for mode {bad_mode}'
            assert not os.path.exists(sock), f'socket created for bad mode {bad_mode}'

        port = pick_udp_port()
        platform_cfg = pathlib.Path(directory) / 'platform.toml'
        platform_cfg.write_text(
            f'schema_version = 1\n'
            f'[[domains]]\nname = "plat"\ninterface = "{interface}"\naddress = "127.0.0.1"\n'
            f'[domains.qos.udp]\ndscp = 34\n'
        )
        log_path = pathlib.Path(directory) / 'daemon.log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen(
                [
                    daemon,
                    '--socket', sock,
                    '--socket-mode', '0660',
                    '--lock-platform-config',
                    '--config', str(platform_cfg),
                    '--workers', '2',
                    '--log-console',
                ],
                stdout=log, stderr=log,
            )
            apps = []
            try:
                wait_socket(sock, proc)
                mode = stat.S_IMODE(os.stat(sock).st_mode)
                assert mode == 0o660, f'expected socket mode 0o660, got {oct(mode)}'

                # App submitting [[domains]] must be rejected.
                s1 = socket.socket(socket.AF_UNIX)
                s1.settimeout(5)
                s1.connect(sock)
                apps.append(s1)
                send(s1, {
                    'id': 1, 'session': None,
                    'command': {'Attach': {
                        'name': 'rogue-domain',
                        'config': (
                            'schema_version = 1\n'
                            f'[[domains]]\nname = "rogue"\ninterface = "{interface}"\naddress = "127.0.0.1"\n'
                        ),
                    }},
                })
                msg = recv(s1)
                assert 'Err' in msg['Result']['result'], msg
                assert msg['Result']['result']['Err']['code'] == 'InvalidConfig', msg
                assert 'domains' in msg['Result']['result']['Err']['message'], msg

                # App submitting [[security_profiles]] pointing to a nonexistent file
                # must be rejected BEFORE touching the filesystem.
                s2 = socket.socket(socket.AF_UNIX)
                s2.settimeout(5)
                s2.connect(sock)
                apps.append(s2)
                missing_path = str(pathlib.Path(directory) / 'must-not-open.pem')
                send(s2, {
                    'id': 1, 'session': None,
                    'command': {'Attach': {
                        'name': 'rogue-sec',
                        'config': (
                            'schema_version = 1\n'
                            f'[[security_profiles]]\nname = "bad"\ntrust_file = "{missing_path}"\n'
                        ),
                    }},
                })
                msg = recv(s2)
                assert 'Err' in msg['Result']['result'], msg
                err_msg = msg['Result']['result']['Err']['message']
                assert msg['Result']['result']['Err']['code'] == 'InvalidConfig', msg
                assert 'security_profiles' in err_msg, msg
                assert 'No such file' not in err_msg and missing_path not in err_msg, msg

                # Two independent apps declaring ONLY services / remote_services referencing
                # the preloaded domain must connect, provide, call, and subscribe normally.
                provider_cfg = (
                    f'schema_version = 1\n'
                    f'[[services]]\ndomain = "plat"\nservice_id = 0x1300\ninstance_id = 1\nmajor = 1\n'
                    f'udp_port = {port}\ngroups = [1]\n'
                    f'[[services.methods]]\nid = 1\ntransport = "udp"\n'
                    f'[[services.events]]\nid = 0x8001\ntransport = "udp"\ngroups = [1]\n'
                )
                consumer_cfg = (
                    f'schema_version = 1\n'
                    f'[[remote_services]]\ndomain = "plat"\nservice_id = 0x1300\ninstance_id = 1\nmajor = 1\n'
                    f'address = "127.0.0.1"\nudp_port = {port}\ngroups = [1]\n'
                    f'[[remote_services.methods]]\nid = 1\ntransport = "udp"\n'
                    f'[[remote_services.events]]\nid = 0x8001\ntransport = "udp"\ngroups = [1]\n'
                )
                provider = connect(sock, proc)
                apps.append(provider)
                psess = request(provider, None, 1, {'Attach': {'name': 'prov', 'config': provider_cfg}})['Attached']['session']
                pseq = ready(provider, psess, 2)
                key = dict(domain='plat', service_id=0x1300, instance_id=1, major=1)
                request(provider, psess, pseq, {'RegisterMethod': {'service': key, 'method': 1}})
                ev_handle = request(provider, psess, pseq + 1, {'RegisterEvent': {'service': key, 'event': 0x8001}})['Handle']['handle']
                request(provider, psess, pseq + 2, {'Provide': {'service': key}})

                consumer = connect(sock, proc)
                apps.append(consumer)
                csess = request(consumer, None, 1, {'Attach': {'name': 'cons', 'config': consumer_cfg}})['Attached']['session']
                request(consumer, csess, 2, {'Use': {'service': key}})
                request(consumer, csess, 3, {'Subscribe': {'service': key, 'events': [0x8001]}})

                # Verify RPC call succeeds.
                send(consumer, {'id': 4, 'session': csess, 'command': {'Call': {
                    'service': key, 'method': 1, 'payload': list(b'ping'),
                    'timeout_ms': 2000, 'fire_and_forget': False,
                }}})
                token = None
                while True:
                    m = recv(provider)
                    if 'Event' in m and 'Invocation' in m['Event']:
                        inv = m['Event']['Invocation']
                        assert bytes(inv['payload']) == b'ping', inv
                        token = inv['token']
                        break
                send(provider, {'id': pseq + 3, 'session': psess, 'command': {'Reply': {
                    'confirm': False, 'token': token, 'message_type': 0x80,
                    'return_code': 0, 'payload': list(b'pong'),
                }}})
                while True:
                    m = recv(consumer)
                    if 'Result' in m and m['Result']['id'] == 4:
                        reply = m['Result']['result']['Ok']['Response']
                        assert bytes(reply['payload']) == b'pong', reply
                        break

                # Verify event publish delivers to consumer.
                request(provider, psess, pseq + 4, {'Publish': {'handle': ev_handle, 'payload': list(b'evt1')}})
                got_event = False
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    m = recv(consumer)
                    if 'Event' in m and 'Notification' in m['Event']:
                        assert bytes(m['Event']['Notification']['payload']) == b'evt1', m
                        got_event = True
                        break
                assert got_event, 'consumer did not receive event'
            finally:
                for app in apps:
                    app.close()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    print('PASS: --socket-mode 0660 and --lock-platform-config isolation verified')


if __name__ == '__main__':
    main()
