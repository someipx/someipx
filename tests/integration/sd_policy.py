#!/usr/bin/env python3
"""Independent UDP peer: Use/Watch/wildcard Find share domain policy, not Offer overrides."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from discovery_smoke import entry, option, packet
from sd_multicast import multicast_peer, sd_endpoint
from network_smoke import ROOT, request, recv


def expect_silence(peer, duration):
    previous = peer.gettimeout()
    peer.settimeout(duration)
    try:
        data, _ = peer.recvfrom(2048)
        raise AssertionError(('unexpected SD response', data.hex()))
    except socket.timeout:
        pass
    finally:
        peer.settimeout(previous)


def passive_policy():
    """PRS_SOMEIPSD_00502: omitted client timings never initiate Find."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, tempfile.TemporaryDirectory(prefix='someipx-passive-') as temp:
        peer.bind(('127.0.0.1', 0)); peer.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
            reserved.bind(('127.0.0.1', 0)); sdport = reserved.getsockname()[1]
        multicast = multicast_peer(group='239.255.43.75', port=sdport)
        config = f"""schema_version=1
[[domains]]
name='passive'
interface='{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}'
address='127.0.0.1'
[domains.discovery]
local_port={sdport}
target='239.255.43.75:{sdport}'
[[remote_services]]
address='127.0.0.1'
domain='passive'
service_id=4660
instance_id=1
major=1
udp_port={peer.getsockname()[1]}
ttl_seconds=1
groups=[1]
[[remote_services.events]]
id=32769
transport='udp'
groups=[1]
"""
        path = str(Path(temp) / 'sdk.sock')
        with (Path(temp) / 'daemon.log').open('w+') as log:
            daemon = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', path], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while not os.path.exists(path):
                    assert daemon.poll() is None and time.monotonic() < deadline
                    time.sleep(.01)
                with socket.socket(socket.AF_UNIX) as app:
                    app.settimeout(3); app.connect(path)
                    session = request(app, None, 1, {'Attach': {'name': 'passive', 'config': config}})['Attached']['session']
                    key = dict(domain='passive', service_id=4660, instance_id=1, major=1)
                    request(app, session, 2, {'Use': {'service': key}})
                    request(app, session, 3, {'Find': dict(key, minor=0)})
                    handle = request(app, session, 4, {'Subscribe': dict(service=key, events=[32769])})['Handle']['handle']
                    expect_silence(peer, .05)
                    expect_silence(multicast, .3)
                    for sequence in [1, 3]:
                        peer.sendto(packet(entry(1, ttl=1, count=1), option(peer.getsockname()[1]), session=sequence), ('127.0.0.1', sdport))
                        subscribe, _ = peer.recvfrom(2048)
                        assert subscribe[24] == 6 and subscribe[33:36] != b'\0\0\0', subscribe.hex()
                        ack = bytearray(entry(7, ttl=1)); ack[13] = subscribe[37] & 15
                        peer.sendto(packet(bytes(ack), session=sequence+1), ('127.0.0.1', sdport))
                        deadline = time.monotonic() + 2
                        while True:
                            notice = recv(app).get('Event', {}).get('Subscription', {})
                            if notice.get('handle') == handle and notice.get('state') == 'Active':
                                break
                            assert time.monotonic() < deadline
                        if sequence == 1:
                            # Renewals may be emitted, but the expired Offer must
                            # not turn this passive query into an active Find.
                            deadline = time.monotonic() + 1.3
                            peer.settimeout(.1)
                            while time.monotonic() < deadline:
                                try:
                                    message, _ = peer.recvfrom(2048)
                                except socket.timeout:
                                    continue
                                length = int.from_bytes(message[20:24], 'big')
                                assert all(message[i] != 0 for i in range(24, 24+length, 16)), message.hex()
                            peer.settimeout(2)
            except Exception:
                log.flush(); log.seek(0); print(log.read())
                raise
            finally:
                daemon.send_signal(signal.SIGINT); daemon.wait(timeout=10)
                multicast.close()
                assert daemon.returncode == 0
    print('PASS omitted SD client timings: no active Find / Offer subscription / TTL expiry remains passive / recovery')


def main():
    passive_policy()
    observations = []
    for mode in ['use', 'watch', 'wildcard', 'release-use', 'release-watch']:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, tempfile.TemporaryDirectory(prefix='someipx-policy-') as temp:
            peer.bind(('127.0.0.1', 0))
            peer.settimeout(1.5)
            # Reserve all three endpoints simultaneously; release daemon ports only at startup.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sd, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data:
                sd.bind(('127.0.0.1', 0)); data.bind(('127.0.0.1', 0))
                sdport = sd.getsockname()[1]; dataport = data.getsockname()[1]
            multicast = multicast_peer(group='239.255.43.75', port=sdport)
            config = f'''schema_version=1
[[domains]]
name='local'
interface='{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}'
address='127.0.0.1'
[domains.discovery]
local_port={sdport}
target='239.255.43.75:{sdport}'
[domains.discovery.find]
initial_delay_min_ms=180
initial_delay_max_ms=180
repetition_base_ms=70
repetitions=1
[[services]]
domain='local'
service_id=4660
instance_id=1
major=1
udp_port={dataport}
[services.offer_timing]
initial_delay_min_ms=2000
initial_delay_max_ms=2000
repetition_base_ms=900
repetitions=0
cyclic_offer_ms=3000
[[services.methods]]
id=1
transport='udp'
'''
            path = str(Path(temp) / 'sdk.sock')
            with (Path(temp) / 'daemon.log').open('w+') as log:
                daemon = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', path], stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 5
                    while not os.path.exists(path):
                        assert daemon.poll() is None
                        assert time.monotonic() < deadline
                        time.sleep(.01)
                    with socket.socket(socket.AF_UNIX) as app:
                        app.settimeout(5); app.connect(path)
                        session = request(app, None, 1, {'Attach': {'name': 'policy', 'config': config}})['Attached']['session']
                        key = {'domain': 'local', 'service_id': 4660, 'instance_id': 1, 'major': 1}
                        query = {'domain': 'local', 'service_id': 4660, 'instance_id': None if mode == 'wildcard' else 1, 'major': 1, 'minor': 0}
                        command = {'Use': {'service': key}} if mode in ('use', 'release-use') else {'Find': query}
                        started = time.monotonic()
                        first_handle = request(app, session, 2, command)['Handle']['handle']
                        if mode.startswith('release-'):
                            other = {'Find': query} if mode == 'release-use' else {'Use': {'service': key}}
                            request(app, session, 3, other)
                        expected_minors = {0xffffffff} if mode == 'use' else {0}
                        if mode.startswith('release-'):
                            # Use queries minor=0xffffffff while Find(query) uses minor=0;
                            # the two distinct SD Find entries have independent timers and
                            # may arrive either aggregated or in separate datagrams.
                            expected_minors = {0xffffffff, 0}
                        primary_minor = 0xffffffff if mode in ('use', 'release-use') else 0
                        seen = {minor: [] for minor in expected_minors}
                        deadline = time.monotonic() + 2.5
                        while any(len(times) < 2 for times in seen.values()):
                            remaining = deadline - time.monotonic()
                            assert remaining > 0, (mode, seen)
                            multicast.settimeout(remaining)
                            frame, source = multicast.recvfrom(2048)
                            now = time.monotonic()
                            assert source == ('127.0.0.1', sdport), source
                            entry_bytes = int.from_bytes(frame[20:24], 'big')
                            for offset in range(24, 24 + entry_bytes, 16):
                                assert frame[offset] == 0, frame.hex()
                                assert frame[offset + 4:offset + 6] == b'\x12\x34', frame.hex()
                                assert frame[offset + 9:offset + 12] == b'\0\0\1', frame.hex()
                                minor = int.from_bytes(frame[offset + 12:offset + 16], 'big')
                                assert minor in seen, (mode, minor, frame.hex())
                                seen[minor].append(now)
                        multicast.settimeout(1.5)
                        for minor, times in seen.items():
                            init_s = times[0] - started
                            rep_s = times[1] - times[0]
                            assert .14 <= init_s < 1.5, (mode, hex(minor), init_s)
                            assert .035 <= rep_s < .4, (mode, hex(minor), rep_s)
                        initial = seen[primary_minor][0] - started
                        repeat = seen[primary_minor][1] - seen[primary_minor][0]
                        # PRS_SOMEIPSD_00843: flag=0 Entries cannot cause
                        # even a rejection response from this known SD peer.
                        peer.sendto(packet(entry(0), sd_endpoint(peer), session=1), ('127.0.0.1', sdport))
                        expect_silence(peer, .05)
                        ignored = bytearray(packet(entry(6, count=1), option(peer.getsockname()[1]), session=2))
                        ignored[16] &= ~0x40
                        peer.sendto(ignored, ('127.0.0.1', sdport))
                        expect_silence(peer, .12)
                        expect_silence(multicast, .12)
                        if mode.startswith('release-'):
                            request(app, session, 4, {'Release': {'handle': first_handle}})
                            # Let intent reconciliation remove only the released owner.
                            time.sleep(.1)
                            peer.sendto(packet(entry(1, count=1), option(peer.getsockname()[1]), session=3), ('127.0.0.1', sdport))
                            time.sleep(.1)
                            peer.sendto(packet(entry(1, ttl=0, count=1), option(peer.getsockname()[1]), session=4), ('127.0.0.1', sdport))
                            # StopOffer is not TTL loss: the remaining intent
                            # waits passively rather than starting another Find.
                            expect_silence(peer, .1)
                            expect_silence(multicast, .4)
                            app.settimeout(.05)
                            while True:
                                try: recv(app)
                                except socket.timeout: break
                            app.settimeout(5)
                            peer.sendto(packet(entry(1, count=1), option(peer.getsockname()[1]), session=5), ('127.0.0.1', sdport))
                            deadline = time.monotonic() + 2
                            while time.monotonic() < deadline:
                                event = recv(app).get('Event', {})
                                notice = event.get('Discovered', event.get('Service', {}))
                                if notice.get('available', notice.get('discovered', False)):
                                    break
                            else:
                                raise AssertionError('remaining intent did not accept a new Offer')
                            expect_silence(peer, .12)
                        observations.append({'mode': mode, 'initial_ms': round(initial * 1000, 3), 'repeat_ms': round(repeat * 1000, 3)})
                except Exception:
                    log.flush(); log.seek(0); print(log.read())
                    raise
                finally:
                    daemon.send_signal(signal.SIGINT)
                    daemon.wait(timeout=10)
                    multicast.close()
    print('PASS SD role policies:', observations)


if __name__ == '__main__':
    main()
