"""A Field received before its ACK cannot silently vanish when 32 slots are full."""
from contextlib import closing
import os
from pathlib import Path
import socket
import tempfile
import time

from discovery_smoke import packet
from ipc import recv
from sd_conformance import entry, endpoint
from sd_multicast import multicast_peer, unicast_peer, sd_endpoint
from secure_events import Native, KEY, options
from secure_protocol_peer import frame
from service_tokens import Peer


def run(directory, multicast, control, data):
    members = list(range(32769, 32802))
    sd_port = multicast.getsockname()[1]
    config = f'''schema_version=1
[[domains]]
name="secure"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={sd_port}
target="239.255.43.93:{sd_port}"
[domains.discovery.subscription]
retry_delay_ms=5000
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port={data.getsockname()[1]}
ttl_seconds=60
groups=[1]
''' + ''.join(f'[[remote_services.events]]\nid={n}\ntransport="udp"\ngroups=[1]\n' for n in members)
    # Only the last member is a Field. The provider may repeat its initial
    # on explicit request; it must never replay the other 32 ordinary Events.
    config += f'[[remote_services.fields]]\nname="state"\nnotifier={members[-1]}\n'
    with closing(Native(directory, config)) as node:
        # A second local consumer subscribes to the 32 ordinary Events so their
        # pre-ACK samples have live eligible recipients and fill all 32 slots;
        # unsubscribed events are dropped immediately without consuming buffer space.
        sibling = Peer(str(node.path), 'ordinary-events', config)
        with closing(sibling.socket):
            sibling.ok({'Use': dict(service=KEY)})
            sibling_handle = sibling.ok({'Subscribe': dict(service=KEY, events=members[:-1])})['Handle']['handle']
            node.command({'Use': dict(service=KEY)})
            handle = node.command({'Subscribe': dict(service=KEY, events=[members[-1]])})['Handle']['handle']
            offer_seq = 0

            def next_subscribe(initial):
                nonlocal offer_seq
                deadline = time.monotonic()+5
                control.settimeout(.12)
                while time.monotonic() < deadline:
                    if initial:
                        offer_seq += 1
                        control.sendto(packet(entry(1, count=2, ttl=60), endpoint(data.getsockname()[1])+sd_endpoint(control), session=offer_seq), multicast.getsockname())
                    try:
                        message, peer = control.recvfrom(65535)
                    except socket.timeout:
                        continue
                    rows = [message[i:i+16] for i in range(24, 24+int.from_bytes(message[20:24], 'big'), 16) if message[i] == 6]
                    if not rows or not any(int.from_bytes(row[9:12], 'big') for row in rows):
                        continue
                    if not initial:
                        assert [int.from_bytes(row[9:12], 'big') > 0 for row in rows] == [False, True], rows
                    target = next((ip, port) for kind, proto, ip, port in options(message) if (kind, proto) == (4, 17))
                    return peer, rows[-1][13]&15, target
                raise AssertionError(('missing subscription exchange', initial))

            peer, counter, dest = next_subscribe(True)
            for i, member in enumerate(members):
                data.sendto(frame(bytes([i]), method=member, session=i+1), dest)
                time.sleep(.004)
            node.app.settimeout(4)
            while True:
                event = recv(node.app)['Event']
                sub = event.get('Subscription', {})
                assert sub.get('state') != 'Active' and 'Notification' not in event, event
                if sub.get('handle') == handle and sub['state'] == 'Rejected':
                    break
            control.sendto(packet(entry(7, ttl=60, counter=counter), session=1), peer)
            peer, counter, dest = next_subscribe(False)
            control.sendto(packet(entry(7, ttl=60, counter=counter), session=2), peer)
            data.sendto(frame(b'current', method=members[-1], session=34), dest)
            active = delivered = False
            deadline = time.monotonic()+5
            while not (active and delivered):
                assert time.monotonic() < deadline, ('missing initial recovery', active, delivered)
                event = recv(node.app)['Event']
                sub = event.get('Subscription', {})
                active |= sub.get('handle') == handle and sub.get('state') == 'Active'
                if 'Notification' in event:
                    n = event['Notification']
                    assert n['event'] == members[-1] and bytes(n['payload']) == b'current' and not delivered
                    delivered = True
            sibling.ok({'Release': dict(handle=sibling_handle)})
            node.command({'Release': dict(handle=handle)})


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, multicast_peer(group='239.255.43.93') as multicast, \
            unicast_peer(exclude_ports=(multicast.getsockname()[1],)) as control, unicast_peer() as data:
        run(Path(tmp), multicast, control, data)
    print('PASS full pre-ACK notification queue: explicit rejection, initial requested again, current Field delivered')
