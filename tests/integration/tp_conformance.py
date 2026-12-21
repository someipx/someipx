#!/usr/bin/env python3
"""Independent raw UDP TP audit vectors, three receiver roles and concurrent peers.

Retains every sent/received datagram and per-case expected/actual outcomes. Local
loopback validation only; neither DTLS nor physical two-host conformance claimed.
"""
import argparse
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, port, request


def vectors():
    a, b, c = b'a' * 16, b'b' * 16, b'c'
    # (offset, more, data, reserved), or raw malformed TP payload.
    first, middle, last = (0, 1, a, 0), (16, 1, b, 0), (32, 0, c, 0)
    return [
        ('ascending', [first, middle, last], a + b + c),
        ('descending', [last, middle, first], a + b + c),
        ('reserved-ignored', [(0, 1, a, 14), (16, 0, c, 14)], a + c),
        ('duplicate-overwrite', [first, (0, 1, b, 0), (16, 0, c, 0)], b + c),
        ('overlap-overwrite', [(0, 1, a + a, 0), middle, last], a + b + c),
        ('gap-waits-product-deviation', [first, last, middle], a + b + c),
        ('missing-never-delivered', [first, last], None),
        ('malformed-alignment-cancels', [first, (16, 1, b'x', 0), (16, 0, c, 0)], None),
        ('truncated-header-cancels', [first, b'\0\0\0', (16, 0, c, 0)], None),
        ('conflicting-terminal-cancels', [last, (16, 0, c, 0), first], None),
    ]


def run(directory):
    directory.mkdir(parents=True)
    incoming, events = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0))
    peer.settimeout(3)
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="tp-audit"
interface="{interface}"
address="127.0.0.1"
tp_reassembly_timeout_ms=1000
[[services]]
domain="tp-audit"
service_id=4660
instance_id=1
major=1
udp_port={incoming}
[[services.methods]]
id=1
transport="udp"
[[remote_services]]
address="127.0.0.1"
domain="tp-audit"
service_id=4661
instance_id=1
major=1
udp_port={peer.getsockname()[1]}
groups=[1]
static_subscription={{groups=[1],local_endpoint="127.0.0.1:{events}"}}
[[remote_services.methods]]
id=1
transport="udp"
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
'''
    (directory / 'config.toml').write_text(config)
    transcript, outcomes, failures, apps = [], [], [], []
    key = dict(domain='tp-audit', service_id=4660, instance_id=1, major=1)
    remote = dict(key, service_id=4661)
    with tempfile.TemporaryDirectory(prefix='sx-tp-ipc-') as ipc_directory, (directory / 'daemon.log').open('w') as log:
        path = str(pathlib.Path(ipc_directory) / 'sdk.sock')
        process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', path], stdout=log, stderr=log)
        try:
            provider = connect(path, process)
            apps.append(provider)
            ps = request(provider, None, 1, {'Attach': dict(name='provider', config=config)})['Attached']['session']
            request(provider, ps, 2, {'RegisterMethod': dict(service=key, method=1)})
            request(provider, ps, 3, {'Provide': dict(service=key)})

            def echo():
                try:
                    sequence = 10
                    while True:
                        invocation = recv(provider).get('Event', {}).get('Invocation')
                        if invocation:
                            sequence += 1
                            send(provider, dict(id=sequence, session=ps, command={'Reply': dict(token=invocation['token'], return_code=0, payload=invocation['payload'])}))
                except (EOFError, OSError):
                    pass
                except Exception as error:
                    failures.append(repr(error))
            threading.Thread(target=echo, daemon=True).start()
            consumer = connect(path, process)
            apps.append(consumer)
            cs = request(consumer, None, 1, {'Attach': dict(name='consumer', config=config)})['Attached']['session']
            request(consumer, cs, 2, {'Use': dict(service=remote)})
            request(consumer, cs, 3, {'Subscribe': dict(service=remote, events=[32769])})
            while recv(consumer).get('Event', {}).get('Subscription', {}).get('state') != 'Active':
                pass
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            apps.append(client)
            client.settimeout(.25)

            def packet(service, method, client_id, session, kind, body):
                return struct.pack('!HHIHHBBBB', service, method, len(body) + 8, client_id, session, 1, 1, kind, 0) + body

            def emit(sock, target, data, label):
                sock.sendto(data, target)
                transcript.append(dict(direction='sent', label=label, peer=target, monotonic_ns=time.monotonic_ns(), hex=data.hex()))

            def received(sock):
                data, address = sock.recvfrom(65536)
                transcript.append(dict(direction='received', peer=address, monotonic_ns=time.monotonic_ns(), hex=data.hex()))
                return data

            # Actual listener readiness, no guessed sleep.
            for _ in range(30):
                emit(client, ('127.0.0.1', incoming), packet(4660, 1, 65, 1, 0, b'ready'), 'ready')
                try:
                    assert received(client)[16:] == b'ready'
                    break
                except socket.timeout:
                    pass
            else:
                raise AssertionError('listener never ready')

            for lane in ['request', 'response', 'event']:
                for index, (name, fragments, expected) in enumerate(vectors()):
                    sequence = 100 + index
                    session, client_id = sequence, 0 if lane == 'event' else 65
                    service, method, kind = (4660, 1, 0) if lane == 'request' else (4661, 32769, 2) if lane == 'event' else (4661, 1, 0x80)
                    sock, target = (client, ('127.0.0.1', incoming)) if lane == 'request' else (peer, ('127.0.0.1', events))
                    if lane == 'response':
                        send(consumer, dict(id=sequence, session=cs, command={'Call': dict(service=remote, method=1, payload=[], timeout_ms=400, fire_and_forget=False)}))
                        outbound = received(peer)
                        client_id, session = struct.unpack('!HH', outbound[8:12])
                        # recvfrom provenance gives the actual outbound ephemeral endpoint.
                        target = tuple(transcript[-1]['peer'])
                    for fragment in fragments:
                        body = fragment if isinstance(fragment, bytes) else struct.pack('!I', fragment[0] | fragment[1] | fragment[3]) + fragment[2]
                        emit(sock, target, packet(service, method, client_id, session, kind | 0x20, body), lane + ':' + name)
                    actual = None
                    if lane == 'request':
                        try:
                            actual = received(client)[16:]
                        except socket.timeout:
                            pass
                    elif lane == 'response':
                        while True:
                            result = recv(consumer).get('Result', {})
                            if result.get('id') == sequence:
                                result = result['result']
                                break
                        if 'Ok' in result:
                            actual = bytes(result['Ok']['Response']['payload'])
                        else:
                            assert result['Err']['code'] == 'Timeout', result
                    else:
                        marker = ('barrier-' + name).encode()
                        emit(peer, target, packet(service, method, client_id, session + 1000, kind, marker), 'event-barrier')
                        delivered = []
                        while True:
                            notification = recv(consumer).get('Event', {}).get('Notification')
                            if notification:
                                body = bytes(notification['payload'])
                                if body == marker:
                                    break
                                delivered.append(body)
                        assert len(delivered) <= 1, delivered
                        actual = delivered[0] if delivered else None
                    outcomes.append(dict(lane=lane, case=name, expected=None if expected is None else expected.hex(), actual=None if actual is None else actual.hex(), passed=actual == expected))
                    # Continue every matrix cell so a red run retains all affected roles.

            # V04: ten simultaneous source-port/client buffers, plus session replacement.
            clients = []
            for index in range(10):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2)
                clients.append(sock)
                apps.append(sock)
                emit(sock, ('127.0.0.1', incoming), packet(4660, 1, 70, 500, 0x20, struct.pack('!I', 1) + bytes([index]) * 16), 'parallel-first')
            for index, sock in reversed(list(enumerate(clients))):
                emit(sock, ('127.0.0.1', incoming), packet(4660, 1, 70, 500, 0x20, struct.pack('!I', 16) + b'z'), 'parallel-last')
                data = received(sock)
                expected = bytes([index]) * 16 + b'z'
                assert struct.unpack('!HH', data[8:12]) == (70, 500), data.hex()
                outcomes.append(dict(lane='request', case='parallel-' + str(index), expected=expected.hex(), actual=data[16:].hex(), passed=data[16:] == expected))
            target = ('127.0.0.1', incoming)
            for session, word, body in [(600, 1, b'a' * 16), (601, 16, b'z'), (601, 1, b'b' * 16)]:
                emit(client, target, packet(4660, 1, 65, session, 0x20, struct.pack('!I', word) + body), 'session-replacement')
            data = received(client)
            outcomes.append(dict(lane='request', case='session-replacement', expected=(b'b' * 16 + b'z').hex(), actual=data[16:].hex(), passed=data[16:] == b'b' * 16 + b'z' and struct.unpack('!H', data[10:12])[0] == 601))
            # Same source port/session, distinct Client IDs must also be isolated.
            for cid in [80, 81]:
                emit(client, target, packet(4660, 1, cid, 700, 0x20, struct.pack('!I', 1) + bytes([cid]) * 16), 'client-id-first')
            for cid in [81, 80]:
                emit(client, target, packet(4660, 1, cid, 700, 0x20, struct.pack('!I', 16) + b'z'), 'client-id-last')
                data = received(client)
                expected = bytes([cid]) * 16 + b'z'
                outcomes.append(dict(lane='request', case='client-id-' + str(cid), expected=expected.hex(), actual=data[16:].hex(), passed=data[16:] == expected and struct.unpack('!H', data[8:10])[0] == cid))
            # Independently inspect actual sender output, including every header.
            large = bytes(index % 251 for index in range(5000))
            for offset in range(0, len(large), 1008):
                body = large[offset:offset + 1008]
                emit(client, target, packet(4660, 1, 65, 800, 0x20, struct.pack('!I', offset | int(offset + len(body) < len(large))) + body), 'sender-probe')
            assembled, nonfinal_sizes, offsets = bytearray(), [], []
            while True:
                data = received(client)
                header = struct.unpack('!HHIHHBBBB', data[:16])
                assert header == (4660, 1, len(data) - 8, 65, 800, 1, 1, 0xa0, 0), header
                word = struct.unpack('!I', data[16:20])[0]
                offset, more = word & ~15, word & 1
                assert word & 14 == 0 and offset == len(assembled), data.hex()
                assert len(data) <= 1416
                offsets.append(offset)
                assembled.extend(data[20:])
                if not more:
                    break
                nonfinal_sizes.append(len(data) - 20)
            assert nonfinal_sizes and set(nonfinal_sizes) == {1392}, nonfinal_sizes
            outcomes.append(dict(lane='sender', case='ascending-headers-alignment-reserved-no-overlap', expected=large.hex(), actual=assembled.hex(), offsets=offsets, nonfinal_sizes=nonfinal_sizes, passed=assembled == large))
            assert not failures, failures
            assert all(row['passed'] for row in outcomes), [row for row in outcomes if not row['passed']]
        finally:
            for app in apps:
                app.close()
            peer.close()
            process.send_signal(signal.SIGINT)
            process.wait(timeout=8)
            (directory / 'wire.json').write_text(json.dumps(transcript, indent=2) + '\n')
            (directory / 'results.json').write_text(json.dumps(outcomes, indent=2) + '\n')
            assert process.returncode == 0, process.returncode
    print(f'PASS {len(outcomes)} independent TP matrix cells: request/response/event; ten concurrent peers; session replacement')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    if args.output:
        run(args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='sx-tp-audit-') as directory:
            run(pathlib.Path(directory) / 'run')


if __name__ == '__main__':
    main()
