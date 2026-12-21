#!/usr/bin/env python3
"""Standard multicast SD with independent peers in both native directions."""
import pathlib
import queue
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import os

from ipc import send, recv
from lifecycle_health import connect
from network_smoke import ROOT, request, port
from discovery_smoke import packet
from sd_conformance import entry, endpoint, parse
from sd_multicast import multicast_peer, unicast_peer, sd_endpoint
from secure_protocol_peer import DataPeer, OPENSSL, frame

KEY = dict(domain='secure', service_id=4660, instance_id=1, major=1)
SIZES = (0, 1399, 1400, 1401, 65536, 786432)


def options(data):
    start = 28 + int.from_bytes(data[20:24], 'big')
    end = start + int.from_bytes(data[start-4:start], 'big')
    result = []
    while start < end:
        size = int.from_bytes(data[start:start+2], 'big') + 3
        raw = data[start:start+size]
        if raw[2] in (4, 0x14, 0x24):
            result.append((raw[2], raw[9], socket.inet_ntoa(raw[4:8]), int.from_bytes(raw[10:12], 'big')))
        start += size
    assert start == end
    return result


def configuration(sd, group, transport, data, certificate, key, *, consumer, multicast):
    common = f'''schema_version=1
[[domains]]
name="secure"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="{group}:{sd}"
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=100
[[security_profiles]]
name="test"
trust_file="{certificate}"
certificate_file="{certificate}"
private_key_file="{key}"
server_name="localhost"
'''
    service = f'''[[services]]
security="test"
{'tcp_port' if transport in ('tcp', 'tls') else 'udp_port'}={data}
groups=[1]
domain="secure"
service_id=4660
instance_id=1
major=1
[[services.methods]]
id=1
transport="{transport}"
[[services.events]]
id=32769
transport="{transport}"
groups=[1]
[[services.events]]
id=32770
transport="{transport}"
groups=[1]
[[services.fields]]
name="value"
notifier=32770
'''
    if multicast and not consumer:
        service = service.replace('groups=[1]\ndomain=', f'multicast_groups=[{{group=1,endpoint="{multicast[0]}:{multicast[1]}"}}]\ngroups=[1]\ndomain=', 1)
    if consumer:
        service = service.replace('[[services]]', '[[remote_services]]\naddress="127.0.0.1"').replace('[[services.methods]]', '[[remote_services.methods]]').replace('[[services.events]]', '[[remote_services.events]]').replace('[[services.fields]]', '[[remote_services.fields]]')
    return common + service


class Native:
    def __init__(self, directory, config):
        self.path = directory/'ipc.sock'; cfg = directory/'config.toml'; cfg.write_text(config)
        self.log = (directory/'daemon.log').open('w+')
        self.process = subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--log-console', '--socket', str(self.path), '--config', str(cfg)], stdout=self.log, stderr=self.log)
        self.app = connect(str(self.path), self.process); self.app.settimeout(12)
        self.session = request(self.app, None, 1, {'Attach': {'name': 'application', 'config': config}})['Attached']['session']
        self.sequence = 1

    def command(self, command):
        self.sequence += 1
        return request(self.app, self.session, self.sequence, command)

    def snapshot(self):
        return self.command('Snapshot')['Snapshot']['value']

    def call(self, payload):
        wait_native(self, lambda view: any(service['service'] == KEY and service['providers'] for service in view['objects']['services']), 'remote method registration')
        self.sequence += 1; sequence = self.sequence
        send(self.app, dict(id=sequence, session=self.session,
             command={'Call': dict(service=KEY, method=1, payload=list(payload), timeout_ms=4000, fire_and_forget=False)}))
        deadline = time.monotonic()+6
        while True:
            assert time.monotonic() < deadline, 'missing RPC result'
            result = recv(self.app).get('Result', {})
            if result.get('id') == sequence:
                assert bytes(result['result']['Ok']['Response']['payload']) == payload, result
                return

    def close(self):
        self.app.close()
        try:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(timeout=5)
                raise AssertionError('native daemon failed to stop')
            assert self.process.returncode == 0
        finally:
            self.log.close()


def wait_native(node, predicate, label):
    deadline = time.monotonic()+5
    while True:
        view = node.snapshot()
        if predicate(view):
            return view
        assert time.monotonic() < deadline, (label, view['connections'])
        time.sleep(.01)


def native_reply(node, peer, session):
    payload = b'one physical method and notification association'
    peer.send_bytes(frame(payload, method=1, kind=0, session=session, client=65))
    deadline = time.monotonic()+5
    while True:
        assert time.monotonic() < deadline, 'native provider did not receive RR'
        invocation = recv(node.app).get('Event', {}).get('Invocation')
        if invocation:
            break
    assert bytes(invocation['payload']) == payload
    origin = invocation['context']['origin']['Network']
    assert origin['transport'].lower() == peer.transport and origin['peer'] == f'127.0.0.1:{peer.address[1]}', origin
    node.command({'Reply': dict(token=invocation['token'], message_type=128, return_code=0, payload=list(payload))})
    result = peer.receive()
    assert result['kind'] == 128 and result['client'] == 65 and result['session'] == session
    assert result['payload'] == payload
    return origin['peer']


def notification(peer, payload, method=32769):
    message = peer.receive()
    assert message['kind'] == 2 and message['client'] == 0 and message['session'] != 0, message
    assert message['method'] == method and message['payload'] == payload, (peer.transport, method, len(payload), message)


def run_provider(directory, transport, cert, private_key):
    group = '239.255.43.83'; mc = multicast_peer(group=group); sd = mc.getsockname()[1]
    control = unicast_peer(exclude_ports=(sd,)); control.settimeout(3)
    lease = socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport in ('tcp', 'tls') else socket.SOCK_DGRAM)
    lease.bind(('127.0.0.1', 0)); data = lease.getsockname()[1]
    multicast = ('239.255.43.84', port(socket.SOCK_DGRAM)) if transport == 'udp' else None
    config = configuration(sd, group, transport, data, cert, private_key, consumer=False, multicast=multicast)
    node = peer = None
    try:
        lease.close(); node = Native(directory, config)
        publisher = node.command({'RegisterEvent': dict(service=KEY, event=32769)})['Handle']['handle']
        node.command({'RegisterField': dict(service=KEY, field=1, getter=None, setter=None, notifier=32770, initial=[42])})
        node.command({'RegisterMethod': dict(service=KEY, method=1)})
        node.command({'Provide': dict(service=KEY)})
        while True:
            offer, source = mc.recvfrom(65536)
            assert source == ('127.0.0.1', sd), source
            if any(row['kind'] == 1 and row['service'] == 4660 for row in parse(offer)):
                break
        peer = DataPeer(transport, cert, private_key, directory, server=False, target=('127.0.0.1', data), multicast=multicast)
        if transport in ('tcp', 'tls', 'dtls'):
            wait_native(node, lambda view: any(c['role'] == 'inbound' and c['transport'] == transport and c['state'] == 'ready' and c['peer'] == f'127.0.0.1:{peer.address[1]}' for c in view['connections']['active']), 'secure peer ready')
        opts = endpoint(peer.address[1], protocol=6 if transport in ('tcp', 'tls') else 17) + sd_endpoint(control)
        control.sendto(packet(entry(6, count=2, ttl=10), opts), ('127.0.0.1', sd))
        while True:
            ack, source = control.recvfrom(65536)
            if any(row['kind'] == 7 for row in parse(ack)):
                assert source == ('127.0.0.1', sd)
                assert [(row['kind'], row['ttl']) for row in parse(ack)] == [(7, 10)]
                if multicast:
                    assert (0x14, 17, *multicast) in options(ack), options(ack)
                else:
                    assert options(ack) == []
                break
        notification(peer, b'*', 32770)
        source_before = native_reply(node, peer, 901)
        for size in SIZES:
            payload = bytes(index % 251 for index in range(size))
            node.command({'Publish': dict(handle=publisher, payload=list(payload))})
            notification(peer, payload)
        # The NACK for an unknown group in the same datagram confirms the Stop
        # was processed. A Find is not a unicast barrier: its Offer can be multicast.
        control.sendto(packet(entry(6, count=2, ttl=0)+entry(6, count=2, ttl=10, eventgroup=0xfffe, counter=9), opts, session=2), ('127.0.0.1', sd))
        while True:
            response, _ = control.recvfrom(65536)
            if any(row['kind'] == 7 and row['ttl'] == 0 and row['counter'] == 9 for row in parse(response)):
                break
        node.command({'Publish': dict(handle=publisher, payload=[7])})
        try:
            peer.receive(.3); raise AssertionError('notification after StopSubscribe')
        except TimeoutError:
            pass
        assert native_reply(node, peer, 902) == source_before
        if transport in ('tcp', 'tls', 'dtls'):
            view = node.snapshot()['connections']
            accepted = [c for c in view['active']+view['recent_closed'] if c['role'] == 'inbound' and c['transport'] == transport]
            assert len(accepted) == 1 and accepted[0]['peer'] == source_before, accepted
            assert peer.handshake_count() == 1
        print(f'PASS native provider {transport.upper()} / multicast SD / independent peer / Field initial / all six payload boundaries / one association / unsubscribe keeps RR', flush=True)
    finally:
        if peer: peer.close()
        if node:
            if node.process.poll() is not None and node.process.returncode != 0:
                node.log.flush(); node.log.seek(0); print(node.log.read())
            node.close()
        mc.close(); control.close(); lease.close()


class SdProvider:
    def __init__(self, multicast, control, peer, event_multicast):
        self.multicast, self.control, self.peer = multicast, control, peer
        self.event_multicast = event_multicast
        self.stop = threading.Event(); self.released = threading.Event(); self.active = threading.Event()
        self.errors = queue.Queue(); self.target = None; self.initials = 0
        self.thread = threading.Thread(target=self.run, daemon=True); self.thread.start()

    def run(self):
        multicast_sequence = unicast_sequence = 0; next_offer = 0
        try:
            while not self.stop.is_set():
                if time.monotonic() >= next_offer:
                    multicast_sequence += 1
                    opts = endpoint(self.peer.address[1], protocol=6 if self.peer.transport in ('tcp', 'tls') else 17)+sd_endpoint(self.control)
                    self.control.sendto(packet(entry(1, count=2), opts, session=multicast_sequence), self.multicast.getsockname())
                    next_offer = time.monotonic()+.1
                ready, _, _ = select.select([self.control], [], [], max(0, next_offer-time.monotonic()))
                if not ready: continue
                data, source = self.control.recvfrom(65536)
                for row in parse(data):
                    if row['kind'] != 6 or row['service'] != 4660: continue
                    if row['ttl'] == 0:
                        self.active.clear(); self.released.set(); continue
                    protocol = 6 if self.peer.transport in ('tcp', 'tls') else 17
                    endpoints = [option for option in options(data) if option[0] == 4 and option[1] == protocol]
                    assert len(endpoints) == 1, options(data)
                    _, _, ip, port = endpoints[0]; self.target = (ip, port)
                    opts = endpoint(self.event_multicast[1], kind=0x14, ip=self.event_multicast[0]) if self.event_multicast else b''
                    unicast_sequence += 1
                    self.control.sendto(packet(entry(7, counter=row['counter'], count=int(bool(opts))), opts, session=unicast_sequence), source)
                    if not self.active.is_set():
                        self.peer.notify(b'*', method=32770, target=self.target)
                        self.initials += 1
                    self.active.set()
        except BaseException as error:
            self.errors.put(error)

    def close(self):
        self.stop.set(); self.thread.join(timeout=2)
        assert not self.thread.is_alive()
        if not self.errors.empty(): raise self.errors.get()


def run_consumer(directory, transport, cert, private_key):
    group = '239.255.43.85'; mc = multicast_peer(group=group); sd = mc.getsockname()[1]
    control = unicast_peer(exclude_ports=(sd,))
    multicast = ('239.255.43.86', port(socket.SOCK_DGRAM)) if transport == 'udp' else None
    peer = DataPeer(transport, cert, private_key, directory, server=True)
    config = configuration(sd, group, transport, peer.address[1], cert, private_key, consumer=True, multicast=multicast)
    node = responder = None
    try:
        node = Native(directory, config)
        used = node.command({'Use': dict(service=KEY)})['Handle']['handle']
        subscription = node.command({'Subscribe': dict(service=KEY, events=[32769, 32770])})['Handle']['handle']
        responder = SdProvider(mc, control, peer, multicast)
        active = initial = False
        deadline = time.monotonic()+10
        while not (active and initial):
            assert time.monotonic() < deadline, (transport, active, initial, list(responder.errors.queue))
            event = recv(node.app).get('Event', {})
            active |= event.get('Subscription', {}).get('state') == 'Active'
            initial |= event.get('Notification', {}).get('payload') == [42]
        assert responder.active.wait(3) and responder.initials == 1
        node.call(b'one physical method and notification association')
        view = node.snapshot()['connections']
        associations = [c for c in view['active'] if c['role'] == 'outbound' and c['transport'] == transport]
        assert len(associations) == 1, associations
        local = associations[0]['local']
        assert local == f'{responder.target[0]}:{responder.target[1]}', (local, responder.target)
        if transport in ('tcp', 'tls', 'dtls'): assert peer.handshake_count() == 1
        for size in SIZES:
            payload = bytes(index % 251 for index in range(size))
            peer.notify(payload, target=multicast or responder.target)
            deadline = time.monotonic()+10
            event = recv(node.app).get('Event', {})
            while 'Notification' not in event:
                assert time.monotonic() < deadline, (transport, size, 'notification deadline')
                event = recv(node.app).get('Event', {})
            event = event['Notification']
            assert event['event'] == 32769 and bytes(event['payload']) == payload, (transport, size, event)
        node.command({'Release': dict(handle=subscription)})
        assert responder.released.wait(3), responder.errors.queue
        peer.notify(b'\x07', target=multicast or responder.target)
        node.app.settimeout(.3)
        try:
            while True: assert not recv(node.app).get('Event', {}).get('Notification'), 'notification after release'
        except socket.timeout:
            pass
        node.app.settimeout(12)
        node.call(b'RR remains after subscription release')
        view = node.snapshot()['connections']
        kept = [c for c in view['active'] if c['role'] == 'outbound' and c['transport'] == transport]
        assert len(kept) == 1 and kept[0]['local'] == local, kept
        assert len(peer.requests) == 2 and responder.initials == 1
        if transport in ('tcp', 'tls', 'dtls'): assert peer.handshake_count() == 1
        node.command({'Release': dict(handle=used)})
        wait_native(node, lambda view: not any(c['role'] == 'outbound' and c['transport'] == transport for c in view['connections']['active']), 'last use closes association')
        print(f'PASS native consumer {transport.upper()} / multicast SD / independent peer / Field initial / all six payload boundaries / one association / independent release / cleanup', flush=True)
    except BaseException:
        if node: node.log.flush(); node.log.seek(0); print(node.log.read())
        print(peer.diagnostics())
        if responder and not responder.errors.empty(): print(responder.errors.queue)
        raise
    finally:
        try:
            if responder: responder.close()
        finally:
            try:
                peer.close()
            finally:
                try:
                    if node: node.close()
                finally:
                    mc.close(); control.close()


if __name__ == '__main__':
    # Leave room for ipc.sock.status within macOS's Unix socket path limit.
    with tempfile.TemporaryDirectory(prefix='sx-events-') as temp:
        root = pathlib.Path(temp); certificate, key = root/'cert.pem', root/'key.pem'
        subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                        '-out', str(certificate), '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for transport in ('udp', 'tcp', 'tls', 'dtls'):
            for direction, run in [('provider', run_provider), ('consumer', run_consumer)]:
                directory = root/f'{transport}-{direction}'; directory.mkdir()
                run(directory, transport, certificate, key)
