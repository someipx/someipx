#!/usr/bin/env python3
"""Independent bytes exercise configured TP inactivity in request/response/event lanes.

--output keeps deployed configurations, daemon logs, raw sent bytes with monotonic
send times and observed results. This is a local protocol test, not two-host acceptance.
"""
from log_record import parse_kv, parse_record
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


# Use the same stimulus on either side of the configured deadline, with room
# for CI scheduling. The long gap also detects a hard-coded 1 s expiry.
# Exact deadline equality is tested with explicit timestamps in wire::tp.
CASES = ((80, 300), (800, 300), (2400, 1150))


def run(timeout_ms, target_gap_ms, directory):
    directory.mkdir(parents=True)
    incoming, event_port = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0))
    peer.settimeout(3)
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="tp"
interface="{interface}"
address="127.0.0.1"
tp_reassembly_timeout_ms={timeout_ms}
[[services]]
domain="tp"
service_id=4660
instance_id=1
major=1
udp_port={incoming}
[[services.methods]]
id=1
transport="udp"
[[remote_services]]
address="127.0.0.1"
domain="tp"
service_id=4661
instance_id=1
major=1
udp_port={peer.getsockname()[1]}
groups=[1]
static_subscription={{groups=[1],local_endpoint="127.0.0.1:{event_port}"}}
[[remote_services.methods]]
id=1
transport="udp"
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
'''
    (directory / 'config.toml').write_text(config)
    path = str(directory / 'sdk.sock')
    transcript, results, failures, applications = [], [], [], []
    stopped = threading.Event()
    key = dict(domain='tp', service_id=4660, instance_id=1, major=1)
    remote = dict(key, service_id=4661)
    with (directory / 'console.log').open('w') as log:
        log_cfg = directory / 'daemon-log.toml'
        log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{directory / "daemon.log"}"\n')
        process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--socket', path, '--config', str(log_cfg)], stdout=log, stderr=log)
        try:
            provider = connect(path, process)
            applications.append(provider)
            ps = request(provider, None, 1, {'Attach': {'name': 'provider', 'config': config}})['Attached']['session']
            request(provider, ps, 2, {'RegisterMethod': {'service': key, 'method': 1}})
            request(provider, ps, 3, {'Provide': {'service': key}})

            def echo():
                seq = 4
                try:
                    while not stopped.is_set():
                        invocation = recv(provider).get('Event', {}).get('Invocation')
                        if invocation:
                            send(provider, dict(id=seq, session=ps, command={'Reply': dict(token=invocation['token'], return_code=0, payload=invocation['payload'])}))
                            seq += 1
                except (EOFError, OSError):
                    pass
                except Exception as error:
                    failures.append(repr(error))

            thread = threading.Thread(target=echo, daemon=True)
            thread.start()
            consumer = connect(path, process)
            applications.append(consumer)
            cs = request(consumer, None, 1, {'Attach': {'name': 'consumer', 'config': config}})['Attached']['session']
            request(consumer, cs, 2, {'Use': {'service': remote}})
            # Poll actual effective view, rather than assume actor readiness from a sleep.
            deadline = time.monotonic() + 4
            seq = 3
            while True:
                seq += 1
                snapshot = request(consumer, cs, seq, 'Snapshot')['Snapshot']['value']
                domains = snapshot['diagnostics'].get('domains', [])
                if domains and snapshot['objects']['services'] and any(s['service']['service_id'] == 4661 and s['discovered'] for s in snapshot['objects']['services']):
                    assert domains[0]['tp_reassembly_timeout_ms'] == timeout_ms
                    break
                assert time.monotonic() < deadline, snapshot
                time.sleep(.02)
            (directory / 'effective.json').write_text(json.dumps(snapshot, indent=2) + '\n')
            request(consumer, cs, seq + 1, {'Subscribe': {'service': remote, 'events': [32769]}})
            while recv(consumer).get('Event', {}).get('Subscription', {}).get('state') != 'Active':
                assert time.monotonic() < deadline

            def emit(sock, target, header, offset, more, data, label):
                service, method, client, session, kind = header
                body = struct.pack('!I', offset | more) + data
                packet = struct.pack('!HHIHHBBBB', service, method, len(body) + 8, client, session, 1, 1, kind | 0x20, 0) + body
                stamp = time.monotonic_ns()
                sock.sendto(packet, target)
                transcript.append(dict(label=label, monotonic_ns=stamp, target=target, hex=packet.hex()))
                return stamp

            expected = target_gap_ms < timeout_ms
            first, last = b'a' * 16, b'z'

            def emit_pair(sock, target, header, lane):
                start = emit(sock, target, header, 0, 1, first, f'{lane}-first')
                time.sleep(target_gap_ms / 1000)
                end = emit(sock, target, header, 16, 0, last, f'{lane}-last')
                gap_ms = (end - start) / 1_000_000
                assert (gap_ms < timeout_ms) == expected, (
                    f'{lane}: actual send gap {gap_ms:.1f} ms, target {target_gap_ms} ms; '
                    f'test did not exercise the intended side of the {timeout_ms} ms deadline')
                return gap_ms

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(.35)
                target = ('127.0.0.1', incoming)
                # Wait for real inbound listener with a complete request.
                plain = struct.pack('!HHIHHBBBB', 4660, 1, 9, 65, 1, 1, 1, 0, 0) + b'r'
                for _ in range(30):
                    client.sendto(plain, target)
                    try:
                        assert client.recv(1500)[16:] == b'r'
                        break
                    except socket.timeout:
                        continue
                else:
                    raise AssertionError('provider listener not ready')
                header = (4660, 1, 65, 2, 0)
                gap_ms = emit_pair(client, target, header, 'request')
                # TP inactivity limits the gap between fragments, not the time
                # allowed for the provider to handle and reply to a complete call.
                if expected:
                    client.settimeout(3)
                try:
                    packet = client.recv(1500)
                    assert expected and packet[10:12] == b'\x00\x02' and packet[16:] == first + last, packet.hex()
                    observed = 'complete'
                except socket.timeout:
                    assert not expected, 'missing reassembled request reply'
                    observed = 'expired'
                results.append(dict(lane='request', gap_ms=target_gap_ms, send_gap_ms=gap_ms, expected='complete' if expected else 'expired', actual=observed))
                # New session after expiration remains usable, with no bridge to old fragments.
                header = (4660, 1, 65, 3, 0)
                emit(client, target, header, 16, 0, b'n', 'request-recovery-last-first')
                emit(client, target, header, 0, 1, first, 'request-recovery-first')
                assert client.recv(1500)[16:] == first + b'n'

            send(consumer, dict(id=seq + 2, session=cs, command={'Call': dict(service=remote, method=1, payload=[], timeout_ms=3000, fire_and_forget=False)}))
            packet, target = peer.recvfrom(1500)
            service, method, _, client_id, session_id, _, _, _, _ = struct.unpack('!HHIHHBBBB', packet[:16])
            header = (service, method, client_id, session_id, 0x80)
            gap_ms = emit_pair(peer, target, header, 'response')
            while True:
                result = recv(consumer).get('Result', {})
                if result.get('id') == seq + 2:
                    result = result['result']
                    break
            if expected:
                assert 'Ok' in result and bytes(result['Ok']['Response']['payload']) == first + last, result
            else:
                assert result['Err']['code'] == 'Timeout', result
            results.append(dict(lane='response', gap_ms=target_gap_ms, send_gap_ms=gap_ms, expected='complete' if expected else 'expired', actual=result))

            target = ('127.0.0.1', event_port)
            header = (4661, 32769, 0, 10, 2)
            gap_ms = emit_pair(peer, target, header, 'event')
            # A later complete marker provides a receive barrier; expired data must
            # never be delivered, while live data must precede the marker.
            marker = struct.pack('!HHIHHBBBB', 4661, 32769, 9, 0, 11, 1, 1, 2, 0) + b'm'
            peer.sendto(marker, target)
            delivered = []
            while True:
                notification = recv(consumer).get('Event', {}).get('Notification')
                if notification:
                    payload = bytes(notification['payload'])
                    if payload == b'm':
                        break
                    delivered.append(payload.hex())
            assert delivered == ([(first + last).hex()] if expected else []), delivered
            results.append(dict(lane='event', gap_ms=target_gap_ms, send_gap_ms=gap_ms, expected='complete' if expected else 'expired', actual=delivered))
            view=request(consumer,cs,seq+3,'Snapshot')['Snapshot']['value']
            tp=view['connections']['recent_tp_failures']
            if expected:
                assert not tp, tp
            else:
                assert {(r['service'],r['method'],r['session_id']) for r in tp if r['reason']=='inactivity_timeout'} >= {
                    (4660,1,2),(4661,1,session_id),(4661,32769,10)}, tp
                assert view['connections']['metrics']['tp_timeouts'] >= 3
                diag=next(f['details'] for f in view['recent_failures'] if f['kind']=='call_failures' and f['details']['operation']==seq+2)
                assert diag['error']=='Timeout' and diag['call']['service']==remote and diag['call']['method']==1
                wire_id=diag['call']['outbound']['Network']
                assert (wire_id['client_id'],wire_id['session_id'])==(client_id,session_id)
            assert not failures, failures
        except Exception:
            # CI removes the temporary directory. Keep the actual send timing
            # and receiver diagnostics together with the failing assertion.
            if transcript:
                origin = transcript[0]['monotonic_ns']
                print(f'TP timeout={timeout_ms}ms; sends (ms since first):',
                      [(p['label'], round((p['monotonic_ns'] - origin) / 1e6, 1)) for p in transcript],
                      flush=True)
                for line in (directory / 'daemon.log').read_text().splitlines():
                    if ' WARN ' in line or ' ERROR ' in line:
                        print(line, flush=True)
            raise
        finally:
            stopped.set()
            for app in applications:
                app.close()
            peer.close()
            process.send_signal(signal.SIGINT)
            process.wait(timeout=8)
            (directory / 'wire.json').write_text(json.dumps(transcript, indent=2) + '\n')
            (directory / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
            assert process.returncode == 0, process.returncode
    if not expected:
        records=[parse_record(line) for line in (directory/'daemon.log').read_text().splitlines()]
        detail=next(f for f in (parse_kv(r['text']) for r in records if r['target']=='runtime.failure')
                    if f.get('kind')=='call_failures' and f.get('operation')==str(seq+2))
        assert detail.get('last_confirmed')=='transport_write_complete',detail
        assert any(t.get('cli')==f'0x{client_id:04x}' and t.get('ses')==f'0x{session_id:04x}' and t.get('reason')=='inactivity_timeout'
                   for t in (parse_kv(r['text']) for r in records if r['target']=='network.tp') if t.get('role')=='outbound')
    print(f'PASS TP timeout={timeout_ms}ms: independent request/response/event target gap={target_gap_ms}ms; recovery; effective config')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    if args.output:
        for timeout_ms, gap_ms in CASES:
            run(timeout_ms, gap_ms, args.output.resolve() / str(timeout_ms))
    else:
        with tempfile.TemporaryDirectory(prefix='sx-tp-') as directory:
            for timeout_ms, gap_ms in CASES:
                run(timeout_ms, gap_ms, pathlib.Path(directory) / str(timeout_ms))


if __name__ == '__main__':
    main()
