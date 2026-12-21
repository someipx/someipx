#!/usr/bin/env python3
"""Independent SD peer-capacity, logical identity and diagnostic lifecycle checks.

The wire peer uses Python struct and UDP, not the Rust SD codec. Logical reply
endpoints are opened one at a time; the 1024-peer test needs only four UDP FDs.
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
import time

from lifecycle_health import connect
from network_smoke import ROOT, port, request
from sd_conformance import endpoint, entry, parse

DOMAIN = 'sd-capacity'
STATUS_FIELDS = {
    'peer_capacity', 'peers', 'pending_replies', 'queued_packets',
    'peer_capacity_drops', 'receive_paused', 'send_errors', 'deferred_instances',
}


def run(output):
    output.mkdir(parents=True, exist_ok=True)
    wire, results = [], []
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(('127.0.0.1', 0))
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.bind(('127.0.0.1', 0))
    sd = port(socket.SOCK_DGRAM)
    seen_ports = {control.getsockname()[1], other.getsockname()[1], sd}
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="{DOMAIN}"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="239.255.43.72:{sd}"
'''
    (output / 'config.toml').write_text(config)
    sequence = 0
    observer_sequence = 1
    process = app = observer = first = overflow = None

    def check(name, expected, actual):
        row = dict(case=name, expected=expected, actual=actual, passed=expected == actual)
        results.append(row)
        assert row['passed'], row

    def receiver():
        # Retired logical ports must not be reused: each successful bind is a
        # distinct peer whose SD Session state intentionally outlives its socket.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            number = sock.getsockname()[1]
            if number not in seen_ports:
                seen_ports.add(number)
                sock.settimeout(3)
                return sock
            sock.close()
        raise AssertionError('could not allocate a distinct logical SD endpoint')

    def emit(reply, source=control, logical=True, service=4660):
        nonlocal sequence
        sequence += 1
        # A legal Subscribe for an unknown service must NACK for an admitted
        # peer. Its SD Endpoint Option names the control identity, while the
        # separate business Endpoint Option satisfies the entry's reference.
        options = endpoint(reply.getsockname()[1], kind=0x24) if logical else b''
        options += endpoint(reply.getsockname()[1])
        subscribe = entry(6, count=1, first=int(logical), service=service, counter=3)
        body = b'\xc0\0\0\0' + struct.pack('!I', len(subscribe)) + subscribe + struct.pack('!I', len(options)) + options
        packet = struct.pack('!HHIHHBBBB', 65535, 33024, len(body) + 8, 0, sequence, 1, 1, 2, 0) + body
        source.sendto(packet, ('127.0.0.1', sd))
        wire.append(dict(direction='sent', source=source.getsockname(), logical=reply.getsockname(), hex=packet.hex()))

    def nack(reply, expected_session=None):
        reply.settimeout(3)
        packet, source = reply.recvfrom(65536)
        wire.append(dict(direction='received', source=source, target=reply.getsockname(), hex=packet.hex()))
        rows = parse(packet)
        assert len(rows) == 1 and rows[0]['kind'] == 7 and rows[0]['ttl'] == 0, rows
        session = struct.unpack('!H', packet[10:12])[0]
        if expected_session is not None:
            assert session == expected_session, (expected_session, session)
        return session

    def quiet(sock):
        sock.settimeout(.15)
        try:
            packet, _ = sock.recvfrom(65536)
        except socket.timeout:
            return
        raise AssertionError(('capacity-excluded peer unexpectedly received a reply', packet.hex()))

    def snapshot():
        nonlocal observer_sequence
        observer_sequence += 1
        return request(observer, observer_session, observer_sequence, 'Snapshot')['Snapshot']['value']

    def wait_status(predicate, description):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            last = snapshot()['diagnostics'].get('sd', {}).get(DOMAIN)
            if predicate(last):
                return last
            assert process.poll() is None, 'daemon exited while waiting for SD status'
            time.sleep(.01)
        raise AssertionError((description, last))

    with tempfile.TemporaryDirectory(prefix='sx-sd-capacity-') as tmp, (output / 'daemon.log').open('w+') as log:
        ipc = tmp + '/ipc'
        process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', ipc, '--allow-unconfigured'], stdout=log, stderr=log)
        try:
            observer = connect(ipc, process)
            observer_session = request(observer, None, 1, {'Attach': dict(name='capacity-observer', config='')})['Attached']['session']
            app = connect(ipc, process)
            session = request(app, None, 1, {'Attach': dict(name='capacity-owner', config=config)})['Attached']['session']
            initial = wait_status(lambda value: value is not None, 'SD domain startup')
            check('complete-SD-status-fields', sorted(STATUS_FIELDS), sorted(initial))
            check('default-per-domain-peer-capacity', 1024, initial['peer_capacity'])
            check('new-instance-has-no-peers', 0, initial['peers'])
            check('new-instance-has-no-capacity-drops', 0, initial['peer_capacity_drops'])
            capacity = initial['peer_capacity']
            first = receiver()
            emit(first)
            check('first-admitted-peer-starts-at-session-one', 1, nack(first))
            for _ in range(capacity - 1):
                with receiver() as reply:
                    emit(reply)
                    assert nack(reply) == 1, 'each new logical peer has its own send session'
            full = wait_status(lambda value: value and value['peers'] == capacity and value['pending_replies'] == 0 and value['queued_packets'] == 0, 'peer capacity reached')
            check('capacity-filled-by-logical-options-not-actual-source', capacity, full['peers'])
            check('full-peer-table-does-not-defer-service-instances', 0, full['deferred_instances'])
            check('capacity-fill-has-no-send-errors', 0, full['send_errors'])
            overflow = receiver()
            emit(overflow)
            quiet(overflow)
            excluded = wait_status(lambda value: value and value['peer_capacity_drops'] == 1, 'excluded new logical peer')
            check('excluded-peer-does-not-grow-state', capacity, excluded['peers'])
            emit(first, service=0x7777)
            check('admitted-peer-unknown-service-still-NACKs', 2, nack(first))
            # Only the actual source port changes. The first SD Endpoint Option
            # still selects the admitted logical identity and its next session.
            emit(first, source=other, service=0x7778)
            check('logical-identity-survives-actual-source-port-change', 3, nack(first))
            # Without the SD identity option, the actual sender is a different,
            # capacity-excluded peer even though the business endpoint is known.
            emit(first, source=other, logical=False)
            quiet(other)
            quiet(first)
            excluded = wait_status(lambda value: value and value['peer_capacity_drops'] == 2, 'excluded changed actual source identity')
            check('source-identity-exclusion-keeps-peer-count', capacity, excluded['peers'])
            emit(first, service=0x7779)
            check('excluded-traffic-does-not-consume-known-send-session', 4, nack(first))
            steady = wait_status(lambda value: value and value['pending_replies'] == 0 and value['queued_packets'] == 0, 'reply resources released')
            check('reply-queue-drains', [0, 0, False], [steady['pending_replies'], steady['queued_packets'], steady['receive_paused']])
            check('capacity-exclusions-remain-visible', 2, steady['peer_capacity_drops'])
            # Wait through the independent base-diagnostic refresh: it must not
            # erase a domain's latest resource status.
            time.sleep(1.05)
            check('base-diagnostic-refresh-preserves-SD-status', steady, snapshot()['diagnostics']['sd'][DOMAIN])
            request(app, session, 2, 'Close')
            app.close()
            app = None
            wait_status(lambda value: value is None, 'removed SD instance clears its diagnostic state')
            results.append(dict(case='removed-instance-clears-status', passed=True))
            # Recreating the same domain is a new SD instance, not an eviction
            # policy. Its peer table and counters start empty.
            app = connect(ipc, process)
            restarted_session = request(app, None, 1, {'Attach': dict(name='capacity-owner-restarted', config=config)})['Attached']['session']
            restarted = wait_status(lambda value: value is not None, 'restarted SD instance')
            check('restarted-instance-resets-peers-and-drops', [0, 0], [restarted['peers'], restarted['peer_capacity_drops']])
            request(app, restarted_session, 2, 'Close')
            app.close()
            app = None
            wait_status(lambda value: value is None, 'restarted instance cleanup')
            request(observer, observer_session, observer_sequence + 1, 'Close')
            observer.close()
            observer = None
            process.send_signal(signal.SIGINT)
            process.wait(timeout=8)
            check('daemon-shutdown-success', 0, process.returncode)
            check('daemon-shutdown-removes-IPC-endpoint', False, pathlib.Path(ipc).exists())
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read())
            raise
        finally:
            for sock in [app, observer, first, overflow, control, other]:
                if sock is not None:
                    sock.close()
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                process.wait(timeout=8)
            (output / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
            (output / 'wire.json').write_text(json.dumps(wire, indent=2) + '\n')
    print(f'PASS SD {capacity}-peer capacity / admitted-peer NACK Sessions / SD identity / bounded resources / diagnostics / instance cleanup')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    if args.output:
        run(args.output)
    else:
        with tempfile.TemporaryDirectory(prefix='sx-sd-capacity-results-') as tmp:
            run(pathlib.Path(tmp))


if __name__ == '__main__':
    main()
