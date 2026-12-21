"""A single subscription receives real UDP notifications from 17 multicast groups."""
import os
import pathlib
import socket
import struct
import tempfile
import time
from contextlib import closing

from discovery_smoke import packet
from ipc import recv
from network_smoke import port
from sd_conformance import entry, endpoint
from sd_multicast import multicast_peer, sd_endpoint, unicast_peer
from secure_events import Native, KEY


def run(directory, multicast, control, data):
    groups = range(1, 18)
    sd_port = multicast.getsockname()[1]
    # Distinct group addresses share a port, as allowed for SD multicast endpoints.
    group_port = port(socket.SOCK_DGRAM)
    destinations = {g: (f'239.255.45.{g}', group_port) for g in groups}
    config = f'''schema_version=1
[[domains]]
name="secure"
address="127.0.0.1"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
[domains.discovery]
local_port={sd_port}
target="239.255.43.91:{sd_port}"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port={data.getsockname()[1]}
groups={list(groups)}
''' + ''.join(f'[[remote_services.events]]\nid={32768+g}\ntransport="udp"\ngroups=[{g}]\n' for g in groups)

    with closing(Native(directory, config)) as node:
        node.command({'Use': dict(service=KEY)})
        events = [32768+g for g in groups]
        subscription = node.command({'Subscribe': dict(service=KEY, events=events)})['Handle']['handle']
        offer_seq = ack_seq = 0

        def drain_control():
            previous = control.gettimeout()
            control.setblocking(False)
            try:
                while True:
                    control.recvfrom(65535)
            except (BlockingIOError, socket.timeout):
                pass
            finally:
                control.settimeout(previous)

        def acknowledge(send_offer=True):
            nonlocal offer_seq, ack_seq
            remaining = set(groups)
            deadline = time.monotonic()+5
            control.settimeout(.1)
            need_offer = send_offer
            while remaining and time.monotonic() < deadline:
                if need_offer:
                    offer_seq += 1
                    control.sendto(packet(entry(1, count=2, ttl=60),
                        endpoint(data.getsockname()[1])+sd_endpoint(control), session=offer_seq),
                        multicast.getsockname())
                    need_offer = False
                try:
                    frame, peer = control.recvfrom(65535)
                except socket.timeout:
                    need_offer = True
                    continue
                size = int.from_bytes(frame[20:24], 'big')
                for i in range(24, 24+size, 16):
                    if frame[i] != 6 or not int.from_bytes(frame[i+9:i+12], 'big'):
                        continue
                    g = int.from_bytes(frame[i+14:i+16], 'big')
                    addr, port = destinations[g]
                    ack_seq += 1
                    control.sendto(packet(entry(7, eventgroup=g, counter=frame[i+13]&15,
                        ttl=60, count=1), endpoint(port, kind=0x14, ip=addr), session=ack_seq), peer)
                    remaining.discard(g)
            assert not remaining, ('missing Subscribe', remaining)

        def deliver(wanted, sequence):
            # Repeat until the final ACK has been consumed locally. Unique group
            # payloads distinguish a valid delivery from leakage across sockets.
            missing = set(wanted)
            deadline = time.monotonic()+4
            while missing and time.monotonic() < deadline:
                for g in wanted:
                    payload = bytes((sequence, g))
                    header = struct.pack('!HHIHHBBBB', 4660, 32768+g, 8+len(payload),
                                         0, sequence, 1, 1, 2, 0)
                    data.sendto(header+payload, destinations[g])
                until = time.monotonic()+.12
                while missing and time.monotonic() < until:
                    node.app.settimeout(max(.001, until-time.monotonic()))
                    try:
                        event = recv(node.app).get('Event', {}).get('Notification')
                    except socket.timeout:
                        break
                    if event and event['payload'][0] == sequence:
                        g = event['event']-32768
                        assert event['payload'] == [sequence, g]
                        missing.discard(g)
            node.app.settimeout(5)
            assert not missing, ('missing multicast notifications', missing)

        acknowledge()
        deliver([17], 1)
        deliver(groups, 2)
        node.command({'Release': dict(handle=subscription)})
        # Observe every Stop before reusing the same event groups.
        stops = set(groups)
        deadline = time.monotonic()+5
        while stops and time.monotonic() < deadline:
            try:
                frame, _ = control.recvfrom(65535)
            except socket.timeout:
                continue
            for i in range(24, 24+int.from_bytes(frame[20:24], 'big'), 16):
                if frame[i] == 6 and frame[i+9:i+12] == bytes(3):
                    stops.discard(int.from_bytes(frame[i+14:i+16], 'big'))
        assert not stops, ('missing StopSubscribe', stops)
        # Drop any duplicate round-1 Subscribe packets before re-subscribing so
        # round 2 only ACKs Subscribe entries carrying the new subscription counter.
        drain_control()
        node.command({'Subscribe': dict(service=KEY, events=events)})
        # The round-1 Offer (TTL=60s) is still valid; sending another multicast
        # Offer immediately races with round-2 ACKs via PRS_SOMEIPSD_00449 renewal
        # (resetting sent_once=false and dropping in-flight ACKs).
        acknowledge(send_offer=False)
        deliver([17], 3)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, multicast_peer(group='239.255.43.91') as multicast, \
            unicast_peer(exclude_ports=(multicast.getsockname()[1],)) as control, unicast_peer() as data:
        run(pathlib.Path(tmp), multicast, control, data)
    print('PASS multicast group 17 alone, under competing traffic, and after resubscribe')
