#!/usr/bin/env python3
"""Independent TLS/DTLS peers: SD admission needs the matching live association."""
import os
import pathlib
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from discovery_smoke import packet
from lifecycle_health import connect
from network_smoke import ROOT, request
from sd_conformance import endpoint, entry, parse
from sd_multicast import multicast_peer, unicast_peer, sd_endpoint


OPENSSL = os.environ.get('OPENSSL_CLI', '/opt/homebrew/opt/openssl@3/bin/openssl'
                         if os.uname().sysname == 'Darwin' else 'openssl')


def run(tmp, transport, cert, private_key):
    tcp = transport == 'tls'
    data_lease = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    data_lease.bind(('127.0.0.1', 0))
    data = data_lease.getsockname()[1]
    group = '239.255.43.81'
    multicast = multicast_peer(group=group)
    sd = multicast.getsockname()[1]
    control = unicast_peer(exclude_ports=(sd,))
    control.settimeout(2)
    peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0))
    peer.settimeout(5)
    peer_port = peer.getsockname()[1]
    other = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    other.bind(('127.0.0.1', 0))
    config = f'''schema_version=1
[[domains]]
name="secure-admission"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="{group}:{sd}"
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=1000
[[security_profiles]]
name="test"
trust_file="{cert}"
certificate_file="{cert}"
private_key_file="{private_key}"
server_name="localhost"
[[services]]
domain="secure-admission"
service_id=4660
instance_id=1
major=1
security="test"
{'tcp_port' if tcp else 'udp_port'}={data}
groups=[1]
[[services.events]]
id=32769
transport="{transport}"
groups=[1]
'''
    cfg = tmp / f'{transport}.toml'
    cfg.write_text(config)
    ipc = tmp / f'{transport}.sock'
    client_process = None
    app = None
    with (tmp / f'{transport}.log').open('w+') as log:
        # Keep the daemon's ports reserved until every independent peer is bound.
        data_lease.close()
        daemon = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--log-console', '--socket', str(ipc),
                                   '--config', str(cfg)], stdout=log, stderr=log)
        try:
            app = connect(str(ipc), daemon)
            app.settimeout(5)
            session = request(app, None, 1, {'Attach': {'name': 'provider', 'config': config}})['Attached']['session']
            key = dict(domain='secure-admission', service_id=4660, instance_id=1, major=1)
            request(app, session, 2, {'RegisterEvent': {'service': key, 'event': 32769}})
            request(app, session, 3, {'Provide': {'service': key}})
            sequence = 3
            sd_sequence = 0

            def snapshot():
                nonlocal sequence
                sequence += 1
                return request(app, session, sequence, 'Snapshot')['Snapshot']['value']

            def wait_connection(peer_value, state, present=True):
                deadline = time.monotonic() + 5
                while True:
                    view = snapshot()
                    found = any(c['role'] == 'inbound' and c['transport'] == transport
                                and c['peer'] == peer_value and c['state'] == state
                                and any(s['service_id'] == 4660 for s in c['services'])
                                for c in view['connections']['active'])
                    if found == present:
                        return
                    assert time.monotonic() < deadline, view['connections']
                    time.sleep(.01)

            def subscribe(destination, accepted, multicast=False):
                nonlocal sd_sequence
                sd_sequence += 1
                options=endpoint(destination, protocol=6 if tcp else 17)
                if multicast:
                    options+=endpoint(30599,kind=0x14,ip='239.255.43.99')
                options += sd_endpoint(control)
                control.sendto(packet(entry(6, count=3 if multicast else 2), options,
                                      session=sd_sequence), ('127.0.0.1', sd))
                deadline = time.monotonic() + 3
                while True:
                    assert time.monotonic() < deadline, (transport, destination, 'missing ACK/NACK')
                    data_bytes, _ = control.recvfrom(65536)
                    replies = [e for e in parse(data_bytes) if e['kind'] == 7]
                    if replies:
                        assert len(replies) == 1 and replies[0]['ttl'] == (3 if accepted else 0), replies
                        # Unicast ACK must not repeat the TCP/UDP endpoint.
                        length = int.from_bytes(data_bytes[20:24], 'big')
                        assert int.from_bytes(data_bytes[24+length:28+length], 'big') == 0
                        return

            # Wait for the actual Offer before probing a configured secure service.
            deadline = time.monotonic() + 5
            while True:
                assert time.monotonic() < deadline
                b, source = multicast.recvfrom(65536)
                assert source == ('127.0.0.1', sd), source
                if any(e['kind'] == 1 for e in parse(b)):
                    break
            subscribe(peer_port, False)
            if tcp:
                peer.connect(('127.0.0.1', data))
                wait_connection(f'127.0.0.1:{peer_port}', 'handshaking')
                subscribe(peer_port, False)  # TCP established is not TLS established.
                context = ssl.create_default_context(cafile=str(cert))
                peer = context.wrap_socket(peer, server_hostname='localhost')
            else:
                peer.close()  # OpenSSL takes over this exact UDP client endpoint.
                client_process = subprocess.Popen(
                    [OPENSSL, 's_client', '-dtls1_2', '-connect', f'127.0.0.1:{data}',
                     '-bind', f'127.0.0.1:{peer_port}', '-CAfile', str(cert),
                     '-verify_hostname', 'localhost', '-verify_return_error', '-quiet'],
                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_connection(f'127.0.0.1:{peer_port}', 'ready')
            subscribe(other.getsockname()[1], False)  # A different association cannot authorize this peer.
            subscribe(peer_port, True)
            if not tcp:
                subscribe(peer_port, False, multicast=True)
                subscribe(peer_port, True)  # Rejection must not poison the valid association.
            if tcp:
                peer.close()
                wait_connection(f'127.0.0.1:{peer_port}', 'ready', False)
                subscribe(peer_port, False)
            print(f'PASS {transport.upper()} SD requires matching established association; unicast ACK has no endpoints', flush=True)
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read())
            raise
        finally:
            peer.close()
            other.close()
            control.close()
            multicast.close()
            if app:
                app.close()
            if client_process:
                client_process.terminate()
                client_process.communicate(timeout=5)
            daemon.send_signal(signal.SIGINT)
            daemon.wait(timeout=8)
            assert daemon.returncode == 0


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='someipx-sd-security-') as temp:
        directory = pathlib.Path(temp)
        certificate, key_file = directory / 'cert.pem', directory / 'key.pem'
        subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key_file), '-out', str(certificate), '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for mode in ['tls', 'dtls']:
            run(directory, mode, certificate, key_file)
