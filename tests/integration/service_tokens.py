#!/usr/bin/env python3
"""Independent binary IPC peer checks the new Application session token gate."""
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import time
from network_smoke import ROOT, send, recv


class Peer:
    def __init__(self, path, name, config):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(3)
        self.socket.connect(path)
        self.session = None
        self.sequence = 0
        self.results = {}
        self.events = []
        self.session = self.ok({'Attach': {'name': name, 'config': config}})['Attached']['session']

    def submit(self, command):
        self.sequence += 1
        send(self.socket, {'id': self.sequence, 'session': self.session, 'command': command})
        return self.sequence

    def read(self):
        message = recv(self.socket)
        if 'Result' in message:
            result = message['Result']
            self.results[result['id']] = result['result']
        elif 'Event' in message:
            self.events.append(message['Event'])

    def result(self, ident):
        while ident not in self.results:
            self.read()
        return self.results.pop(ident)

    def command(self, command):
        return self.result(self.submit(command))

    def ok(self, command):
        result = self.command(command)
        assert 'Ok' in result, result
        return result['Ok']

    def error(self, command, codes):
        result = self.command(command)
        assert result.get('Err', {}).get('code') in codes, result
        return result['Err']

    def event(self, kind):
        while True:
            for index, event in enumerate(self.events):
                if kind in event:
                    return self.events.pop(index)[kind]
            self.read()


def main():
    reservation = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    reservation.bind(('127.0.0.1', 0))
    port = reservation.getsockname()[1]
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="token-test"
interface="{interface}"
address="127.0.0.1"
[[services]]
domain="token-test"
service_id=4660
instance_id=1
major=1
udp_port={port}
groups=[1]
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="udp"
fire_and_forget=true
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
    key = dict(domain='token-test', service_id=4660, instance_id=1, major=1)
    with tempfile.TemporaryDirectory(prefix='sx-token-', dir='/tmp') as directory:
        path = str(pathlib.Path(directory) / 'sdk')
        log = open(pathlib.Path(directory) / 'daemon.log', 'w+')
        daemon = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--socket', path], stdout=log, stderr=log)
        peers = []
        try:
            for _ in range(300):
                if os.path.exists(path):
                    break
                assert daemon.poll() is None
                time.sleep(.01)
            reservation.close()
            provider, consumer, other = [Peer(path, name, config) for name in ('provider', 'consumer', 'other')]
            peers = [provider, consumer, other]
            consumer.ok('RequireServiceTokens')
            other.ok('RequireServiceTokens')
            consumer.error({'AcquireService': {'service': key, 'minor': 0}}, {'Unavailable'})
            for method in (1, 2):
                provider.ok({'RegisterMethod': {'service': key, 'method': method}})
            publication = provider.ok({'RegisterEvent': {'service': key, 'event': 32769}})['Handle']['handle']
            offer = provider.ok({'Provide': {'service': key}})['Handle']['handle']
            time.sleep(.15)
            first = consumer.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
            second = consumer.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
            assert first != second
            raw = {'service': key, 'method': 2, 'payload': [7], 'timeout_ms': 1000, 'fire_and_forget': True}
            consumer.error({'Call': raw}, {'NotOwner', 'InvalidMessage'})
            consumer.error({'Subscribe': {'service': key, 'events': [32769]}}, {'NotOwner', 'InvalidMessage'})
            call = {'handle': first, 'method': 2, 'payload': [7], 'timeout_ms': 1000}
            other.error({'CallWithToken': call}, {'NotOwner', 'StaleHandle'})
            assert consumer.ok({'CallWithToken': call}) == 'Accepted'
            invocation = provider.event('Invocation')
            assert invocation['fire_and_forget'] and invocation['payload'] == [7]
            consumer.ok({'SubscribeWithToken': {'handle': first, 'events': [32769]}})
            consumer.ok({'SubscribeWithToken': {'handle': second, 'events': [32769]}})
            consumer.ok({'Release': {'handle': first}})
            consumer.error({'CallWithToken': call}, {'StaleHandle', 'AlreadyReleased'})
            provider.ok({'Publish': {'handle': publication, 'payload': [42]}})
            assert consumer.event('Notification')['payload'] == [42]
            pending = consumer.submit({'CallWithToken': {'handle': second, 'method': 1, 'payload': [], 'timeout_ms': 2000}})
            provider.event('Invocation')
            consumer.ok({'Release': {'handle': second}})
            assert consumer.result(pending).get('Err', {}).get('code') in {'Cancelled', 'Unavailable', 'StaleHandle'}
            previous = consumer.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
            provider.ok({'Release': {'handle': offer}})
            provider.ok({'Provide': {'service': key}})
            consumer.error({'CallWithToken': {'handle': previous, 'method': 2, 'payload': [], 'timeout_ms': 1000}}, {'StaleHandle', 'Unavailable'})
            consumer.ok({'AcquireService': {'service': key, 'minor': 0}})
            print('PASS strict session raw-call/subscribe rejection, owner token gate, configured FF, independent token subscriptions, release cancellation, provider incarnation')
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read())
            raise
        finally:
            reservation.close()
            for peer in peers:
                peer.socket.close()
            daemon.send_signal(signal.SIGINT)
            daemon.wait(timeout=10)
            log.close()


def collect_closed_subscriptions(peer, expected_count):
    closed = []
    deadline = time.monotonic() + 3.0
    while len(closed) < expected_count:
        assert time.monotonic() < deadline, f'timed out waiting for Closed events, got {closed}'
        event = peer.event('Subscription')
        if event['state'] == 'Closed':
            closed.append(event['handle'])
    return tuple(closed)


def verify_deterministic_batch_revocation_order():
    """Formal P1 regression: batch token revocation Closed order must replay identically
    across independent `someipxd --workers 1` processes without sorting actual outputs."""
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    key = dict(domain='p1-det', service_id=4660, instance_id=1, major=1)

    for scenario in ('release_token', 'withdraw', 'disconnect'):
        observed_sequences = []
        for _ in range(4):
            reservation = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
            config = f'''schema_version=1
[[domains]]
name="p1-det"
interface="{interface}"
address="127.0.0.1"
[[services]]
domain="p1-det"
service_id=4660
instance_id=1
major=1
udp_port={port}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="udp"
groups=[1]
[[services.events]]
id=32771
transport="udp"
groups=[1]
'''
            with tempfile.TemporaryDirectory(prefix='sx-p1-det-', dir='/tmp') as directory:
                path = str(pathlib.Path(directory) / 'sdk')
                log = open(pathlib.Path(directory) / 'daemon.log', 'w+')
                daemon = subprocess.Popen(
                    [str(ROOT / 'target/debug/someipxd'), '--workers', '1', '--socket', path],
                    stdout=log,
                    stderr=log,
                )
                peers = []
                try:
                    for _ in range(300):
                        if os.path.exists(path):
                            break
                        assert daemon.poll() is None
                        time.sleep(.01)
                    reservation.close()
                    provider = Peer(path, 'provider', config)
                    consumer = Peer(path, 'consumer', config)
                    bystander = Peer(path, 'bystander', config)
                    peers = [provider, consumer, bystander]
                    for ev in (32769, 32770, 32771):
                        provider.ok({'RegisterEvent': {'service': key, 'event': ev}})
                    offer = provider.ok({'Provide': {'service': key}})['Handle']['handle']

                    if scenario == 'release_token':
                        tok = consumer.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
                        sibling_tok = bystander.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
                        sibling_sub = bystander.ok({'SubscribeWithToken': {'handle': sibling_tok, 'events': [32769]}})['Handle']['handle']
                        assert bystander.event('Subscription') == {'handle': sibling_sub, 'state': 'Active'}
                        subs = []
                        for ev in (32769, 32770, 32771):
                            sub = consumer.ok({'SubscribeWithToken': {'handle': tok, 'events': [ev]}})['Handle']['handle']
                            assert consumer.event('Subscription') == {'handle': sub, 'state': 'Active'}
                            subs.append(sub)
                        consumer.ok({'Release': {'handle': tok}})
                        closed = collect_closed_subscriptions(consumer, 3)
                        assert closed == tuple(subs), f'expected canonical order {tuple(subs)}, got {closed}'
                        # Sibling token and subscription must remain valid.
                        bystander.ok({'SubscribeWithToken': {'handle': sibling_tok, 'events': [32770]}})
                    else:
                        toks = [
                            consumer.ok({'AcquireService': {'service': key, 'minor': 0}})['Handle']['handle']
                            for _ in range(3)
                        ]
                        subs = []
                        for tok, ev in zip(toks, (32769, 32770, 32771)):
                            sub = consumer.ok({'SubscribeWithToken': {'handle': tok, 'events': [ev]}})['Handle']['handle']
                            assert consumer.event('Subscription') == {'handle': sub, 'state': 'Active'}
                            subs.append(sub)
                        if scenario == 'withdraw':
                            provider.ok({'Release': {'handle': offer}})
                        else:
                            provider.socket.close()
                            peers.remove(provider)
                        closed = collect_closed_subscriptions(consumer, 3)
                        assert closed == tuple(subs), f'expected canonical order {tuple(subs)}, got {closed}'

                    observed_sequences.append(closed)
                except Exception:
                    log.flush()
                    log.seek(0)
                    print(log.read())
                    raise
                finally:
                    reservation.close()
                    for peer in peers:
                        peer.socket.close()
                    daemon.send_signal(signal.SIGINT)
                    daemon.wait(timeout=10)
                    log.close()

        assert len(set(observed_sequences)) == 1, (
            f'scenario={scenario} produced non-deterministic Closed orders: {observed_sequences}'
        )
    print('PASS deterministic batch revocation Closed order across release_token, withdraw, disconnect')


if __name__ == '__main__':
    main()
    verify_deterministic_batch_revocation_order()
