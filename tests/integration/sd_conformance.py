#!/usr/bin/env python3
"""Independent SD error-handling peer: raw arrays, role-specific policy and isolation.

This uses Python struct, real UDP/multicast and daemon IPC; never Rust's SD codec.
Every matrix cell, wire input/output and application event is retained with --output.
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
from ipc import recv
from lifecycle_health import connect
from network_smoke import ROOT, port, request


def entry(kind, counter=3, count=0, first=0, second=0, second_count=0, service=4660, ttl=3, instance=1, major=1, eventgroup=1):
    tail = struct.pack('!BBH', 0, counter, eventgroup) if kind in (6, 7) else struct.pack('!I', 0)
    return bytes([kind, first, second, count << 4 | second_count]) + struct.pack('!HHB', service, instance, major) + ttl.to_bytes(3, 'big') + tail


def option(kind, data):
    return struct.pack('!HB', len(data), kind) + data


def endpoint(port, kind=4, ip='127.0.0.1', protocol=17):
    return option(kind, b'\0' + socket.inet_aton(ip) + bytes([0, protocol]) + struct.pack('!H', port))


def parse(data):
    assert len(data) >= 28 and struct.unpack('!HH', data[:4]) == (65535, 33024), data.hex()
    n = struct.unpack('!I', data[20:24])[0]
    assert n % 16 == 0 and 28 + n <= len(data), data.hex()
    return [dict(kind=data[i], service=struct.unpack('!H', data[i+4:i+6])[0], counter=data[i+13] & 15, ttl=int.from_bytes(data[i+9:i+12], 'big')) for i in range(24, 24+n, 16)]


def run(output):
    output.mkdir(parents=True)
    wire, results, application, errors = [], [], [], []
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(('127.0.0.1', 0))
    control.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(('127.0.0.1', 0))
    redirect = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    redirect.bind(('127.0.0.1', 0))
    sd, data_port = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
    mixed_tcp_port = port(socket.SOCK_STREAM)
    fixed_multicast = {
        1: ('239.255.43.29', port(socket.SOCK_DGRAM)),
        2: ('239.255.43.30', port(socket.SOCK_DGRAM)),
    }
    tcp_peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_peer.bind(('127.0.0.1', 0))
    tcp_peer.settimeout(3)
    group = '239.255.43.19'
    adaptive_group, adaptive_port = '239.255.43.32', port(socket.SOCK_DGRAM)
    multicast_receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    multicast_receiver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, 'SO_REUSEPORT'):
        multicast_receiver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    multicast_receiver.bind(('', adaptive_port))
    multicast_receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(adaptive_group)+socket.inet_aton('127.0.0.1'))
    receiver.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    config = f'''schema_version=1
[[domains]]
name="sd-audit"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="{group}:{sd}"
[domains.discovery.find]
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=1000
request_response_min_ms=0
request_response_max_ms=0
[[services]]
domain="sd-audit"
service_id=4660
instance_id=1
major=1
udp_port={data_port}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services]]
domain="sd-audit"
service_id=4663
instance_id=1
major=1
udp_port={data_port}
tcp_port={mixed_tcp_port}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="tcp"
groups=[1]
[[services]]
domain="sd-audit"
service_id=4664
instance_id=1
major=1
udp_port={data_port}
groups=[1,2]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="udp"
groups=[2]
[[services.fields]]
name="fixed-value"
notifier=32770
[[services.multicast_groups]]
group=1
endpoint="{fixed_multicast[1][0]}:{fixed_multicast[1][1]}"
[[services.multicast_groups]]
group=2
endpoint="{fixed_multicast[2][0]}:{fixed_multicast[2][1]}"
[[services]]
domain="sd-audit"
service_id=4665
instance_id=1
major=1
udp_port={data_port}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.multicast_groups]]
group=1
endpoint="{adaptive_group}:{adaptive_port}"
threshold=2
[[remote_services]]
address="127.0.0.1"
domain="sd-audit"
service_id=4661
instance_id=1
major=1
udp_port={receiver.getsockname()[1]}
groups=[1]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
'''
    (output/'config.toml').write_text(config)
    session_counter = 0
    target = ('127.0.0.1', sd)

    def send(entries, options=b'', multicast=False, payload=None):
        nonlocal session_counter
        session_counter += 1
        if payload is None:
            payload = b'\xc0\0\0\0' + struct.pack('!I', len(entries)) + entries + struct.pack('!I', len(options)) + options
        data = struct.pack('!HHIHHBBBB', 65535, 33024, len(payload)+8, 0, session_counter, 1, 1, 2, 0) + payload
        address = (group, sd) if multicast else target
        control.sendto(data, address)
        wire.append(dict(direction='sent', target=address, monotonic_ns=time.monotonic_ns(), hex=data.hex()))

    def collect(sock=control, seconds=.16):
        values = []
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            sock.settimeout(max(.001, end-time.monotonic()))
            try:
                data, source = sock.recvfrom(65536)
            except socket.timeout:
                break
            wire.append(dict(direction='received', source=source, monotonic_ns=time.monotonic_ns(), hex=data.hex()))
            values.extend(parse(data))
        return values

    def check(name, expected, actual):
        results.append(dict(case=name, expected=expected, actual=actual, passed=expected == actual))

    with tempfile.TemporaryDirectory(prefix='sx-sd-audit-') as tmp, (output/'daemon.log').open('w') as log:
        process = subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--log-console', '--socket', tmp+'/ipc'], stdout=log, stderr=log)
        apps = []
        stop = threading.Event()
        thread = None
        try:
            app = connect(tmp+'/ipc', process); apps.append(app)
            ps = request(app, None, 1, {'Attach': dict(name='audit-provider', config=config)})['Attached']['session']
            provider_sequence = 1
            def provider_command(command):
                nonlocal provider_sequence
                provider_sequence += 1
                return request(app, ps, provider_sequence, command)
            key = dict(domain='sd-audit', service_id=4660, instance_id=1, major=1)
            event_handle=provider_command({'RegisterEvent': dict(service=key, event=32769)})['Handle']['handle']
            provider_command({'Provide': dict(service=key)})
            mixed_key = dict(key, service_id=4663)
            for event in [32769, 32770]:
                provider_command({'RegisterEvent': dict(service=mixed_key, event=event)})
            provider_command({'Provide': dict(service=mixed_key)})
            fixed_key = dict(key, service_id=4664)
            provider_command({'RegisterEvent': dict(service=fixed_key, event=32769)})
            provider_command({'RegisterField': dict(service=fixed_key, field=1,
                getter=None, setter=None, notifier=32770, initial=[42])})
            provider_command({'Provide': dict(service=fixed_key)})
            adaptive_key = dict(key, service_id=4665)
            adaptive_handle=provider_command({'RegisterEvent': dict(service=adaptive_key, event=32769)})['Handle']['handle']
            provider_command({'Provide': dict(service=adaptive_key)})
            # Actual unicast Find/Offer readiness barrier.
            for _ in range(30):
                send(entry(0, ttl=0))
                if any(e['kind'] == 1 for e in collect()):
                    break
            else:
                raise AssertionError('SD provider not ready')
            ep = endpoint(receiver.getsockname()[1])
            other = endpoint(redirect.getsockname()[1])
            tcp_ep = endpoint(tcp_peer.getsockname()[1], protocol=6)
            configuration = option(1, b'\0\x03key\x04key=\x05key=v\0')
            other_configuration = option(1, b'\0\x09key=other\0')
            malformed_configuration = option(1, b'\0\x03key')
            provider_cases = [
                ('valid-subscribe', entry(6, count=1), ep, [(3,3)]),
                ('configuration-repeated-keys-accepted', entry(6,count=2), ep+configuration, [(3,3)]),
                ('configuration-conflicting-items-not-merged', entry(6,count=3), ep+configuration+other_configuration, [(3,3)]),
                ('configuration-truncated-string-NACK', entry(6,count=2), ep+malformed_configuration, [(3,0)]),
                ('UDP-group-accepts-extra-known-unused-TCP-endpoint', entry(6, count=2), ep+tcp_ep, [(3,3)]),
                ('UDP-group-client-multicast-plus-TCP-without-UDP-endpoint-NACK',
                 entry(6, count=2), tcp_ep+endpoint(port(socket.SOCK_DGRAM),kind=0x14,ip='239.255.43.31'), [(3,0)]),
                ('valid-UDP-subscription-after-missing-UDP-endpoint-rejection',
                 entry(6, count=1), ep, [(3,3)]),
                ('unsupported-business-address-family-NACK', entry(6,count=1), option(6,b'\0'+socket.inet_pton(socket.AF_INET6,'::1')+bytes([0,17])+struct.pack('!H',12345)), [(3,0)]),
                ('unknown-service-NACK', entry(6, count=1, service=4662), ep, [(3,0)]),
                ('unknown-instance-NACK', entry(6, count=1, instance=2), ep, [(3,0)]),
                ('unknown-major-NACK', entry(6, count=1, major=2), ep, [(3,0)]),
                ('unknown-group-NACK', entry(6, count=1, eventgroup=2), ep, [(3,0)]),
                ('unknown-entry-valid-sibling', entry(0xfe, count=1, first=250)+entry(6,count=1), ep, [(3,3)]),
                ('unknown-discardable', entry(6, count=2), ep+option(0x7e,b'\x80'), [(3,3)]),
                ('unknown-mandatory', entry(6, count=2), ep+option(0x7e,b'\0'), [(3,0)]),
                ('short-endpoint', entry(6, count=2), ep+option(4,b'\0\x01'), [(3,0)]),
                ('conflicting-udp', entry(6, count=2), ep+other, [(3,0)]),
                ('too-many-cross-family-endpoints', entry(6,count=3), ep+endpoint(12345,protocol=6)+option(6,b'\0'+socket.inet_pton(socket.AF_INET6,'::1')+bytes([0,17])+struct.pack('!H',12345)), [(3,0)]),
                ('too-many-cross-family-multicast-options', entry(6,count=3), ep+endpoint(12345,kind=0x14,ip=group)+option(0x16,b'\0'+socket.inet_pton(socket.AF_INET6,'ff02::1')+bytes([0,17])+struct.pack('!H',12345)), [(3,0)]),
                ('identical-duplicate', entry(6, count=2), ep+ep, [(3,3)]),
                ('invalid-L4', entry(6, count=2), ep+endpoint(12345,protocol=255), [(3,0)]),
                ('unicast-option-multicast-IP', entry(6, count=2), ep+endpoint(12345,ip=group), [(3,0)]),
                ('empty-run-nonzero-index', entry(6, first=255, second=0, second_count=1), ep, [(3,3)]),
                ('missing-reference-and-valid-sibling', entry(6, counter=4, count=1, first=250)+entry(6,counter=5,count=1), ep, [(4,0),(5,3)]),
                ('two-runs-shared', entry(6,count=1,second=0,second_count=1), ep, [(3,3)]),
                ('SD-reference-not-business-endpoint', entry(6,count=1,first=1), option(0x7e,b'\x80')+endpoint(redirect.getsockname()[1],kind=0x24), [(3,0)]),
            ]
            for name, entries, opts, expected in provider_cases:
                collect(seconds=.01)
                send(entries,opts)
                actual=sorted((e['counter'],e['ttl']) for e in collect() if e['kind']==7)
                check(name,expected,actual)
            # A mixed eventgroup needs every configured transport, and its TCP
            # endpoint is the source endpoint of an already accepted connection.
            def mixed_subscribe(name, options, references, ttl):
                collect(seconds=.01)
                send(entry(6, service=4663, counter=9, **references), options)
                actual = sorted((row['counter'], row['ttl']) for row in collect()
                                if row['kind'] == 7 and row['service'] == 4663)
                check(name, [(9, ttl)], actual)
            mixed_subscribe('mixed-both-endpoints-without-TCP-connection-NACK',
                            ep+tcp_ep, dict(count=2), 0)
            deadline = time.monotonic() + 5
            while True:
                view = provider_command('Snapshot')['Snapshot']['value']
                if any(row['role'] == 'listener' and row['transport'] == 'tcp'
                       and row['local'] == f'127.0.0.1:{mixed_tcp_port}'
                       and row['state'] == 'ready' for row in view['connections']['active']):
                    break
                assert time.monotonic() < deadline, view['connections']
                time.sleep(.01)
            tcp_peer.connect(('127.0.0.1', mixed_tcp_port))
            deadline = time.monotonic() + 5
            while True:
                view = provider_command('Snapshot')['Snapshot']['value']
                if any(row['role'] == 'inbound' and row['transport'] == 'tcp'
                       and row['peer'] == f'127.0.0.1:{tcp_peer.getsockname()[1]}'
                       and row['state'] == 'ready'
                       and any(service['service_id'] == 4663 for service in row['services'])
                       for row in view['connections']['active']):
                    break
                assert time.monotonic() < deadline, view['connections']
                time.sleep(.01)
            mixed_subscribe('mixed-connected-TCP-but-missing-UDP-endpoint-NACK',
                            tcp_ep, dict(count=1), 0)
            mixed_subscribe('mixed-missing-TCP-endpoint-NACK', ep, dict(count=1), 0)
            mixed_subscribe('mixed-connected-TCP-and-both-endpoints-ACK',
                            ep+tcp_ep, dict(count=2), 3)
            mixed_subscribe('mixed-required-transports-in-separate-option-runs-ACK',
                            ep+tcp_ep, dict(count=1, second=1, second_count=1), 3)
            # Fixed server multicast is always selected for these groups. A
            # normal Event needs no client endpoint, but a Field still needs
            # a separate unicast endpoint for its mandatory initial value.
            def multicast_ack_endpoints(data, eventgroup):
                entries_size = struct.unpack('!I', data[20:24])[0]
                options_start = 28 + entries_size
                options_size = struct.unpack('!I', data[24+entries_size:options_start])[0]
                assert options_start + options_size == len(data), data.hex()
                options = []
                cursor = options_start
                while cursor < len(data):
                    length, kind = struct.unpack('!HB', data[cursor:cursor+3])
                    value = data[cursor+3:cursor+3+length]
                    assert len(value) == length
                    options.append((kind, value))
                    cursor += 3 + length
                values = []
                for offset in range(24, 24+entries_size, 16):
                    if (data[offset] != 7 or int.from_bytes(data[offset+4:offset+6], 'big') != 4664
                        or data[offset+13] & 15 != 10
                        or int.from_bytes(data[offset+14:offset+16], 'big') != eventgroup):
                        continue
                    for index, count in [(data[offset+1], data[offset+3] >> 4),
                                         (data[offset+2], data[offset+3] & 15)]:
                        assert index + count <= len(options)
                        for kind, value in options[index:index+count]:
                            assert kind == 0x14 and len(value) == 9, (kind, value.hex())
                            values.append((socket.inet_ntoa(value[1:5]),
                                           int.from_bytes(value[7:9], 'big'), value[6]))
                return values
            def fixed_subscribe(name, eventgroup, options, count, ttl):
                collect(seconds=.01)
                start = len(wire)
                send(entry(6, service=4664, eventgroup=eventgroup, counter=10, count=count), options)
                replies = [row for row in collect() if row['kind'] == 7 and row['service'] == 4664]
                check(name, [(10, ttl)], sorted((row['counter'], row['ttl']) for row in replies))
                addresses = []
                for row in wire[start:]:
                    if row['direction'] == 'received':
                        addresses.extend(multicast_ack_endpoints(bytes.fromhex(row['hex']), eventgroup))
                expected = [(*fixed_multicast[eventgroup], 17)] if ttl else []
                check(name+'-server-multicast-option', expected, addresses)
            client_multicast = endpoint(port(socket.SOCK_DGRAM), kind=0x14, ip='239.255.43.31')
            fixed_subscribe('fixed-multicast-event-no-client-endpoint-ACK', 1, b'', 0, 3)
            fixed_subscribe('fixed-multicast-event-ignores-client-multicast-selection',
                            1, client_multicast, 1, 3)
            fixed_subscribe('fixed-multicast-Field-no-unicast-endpoint-NACK', 2, b'', 0, 0)
            fixed_subscribe('fixed-multicast-Field-client-multicast-only-NACK',
                            2, client_multicast, 1, 0)
            fixed_subscribe('fixed-multicast-Field-with-unicast-endpoint-ACK', 2, ep, 1, 3)
            receiver.settimeout(2)
            initial, source = receiver.recvfrom(65536)
            wire.append(dict(direction='received-field-initial', source=source,
                             monotonic_ns=time.monotonic_ns(), hex=initial.hex()))
            check('fixed-multicast-Field-initial-still-delivered-by-unicast',
                  (4664, 32770, 2, '2a'),
                  (int.from_bytes(initial[:2], 'big'), int.from_bytes(initial[2:4], 'big'),
                   initial[14], initial[16:].hex()))
            # Whole-message structural failure must be silent; valid later messages still work.
            send(b'',payload=b'\xc0\0\0\0'+struct.pack('!I',16)+b'\0'*4)
            check('oversized-entry-array-silent',[],collect())
            send(entry(6,count=1),ep)
            check('unicast-subscription-before-multicast-stops',[(3,3)],
                  sorted((row['counter'],row['ttl']) for row in collect() if row['kind']==7))
            send(entry(6,count=1),ep,multicast=True)
            check('multicast-subscribe-ignored',[],[e for e in collect() if e['kind']==7])
            send(entry(6,counter=3,ttl=0)+entry(6,counter=5,ttl=0)+entry(0),multicast=True)
            mixed=collect(seconds=.2)
            check('multicast-stop-subscribe-ignored',[],[e for e in mixed if e['kind']==7])
            check('valid-Find-after-multicast-stops',1,sum(e['kind']==1 for e in mixed))
            provider_command({'Publish':dict(handle=event_handle,payload=[42])})
            receiver.settimeout(.3)
            try:
                data,source=receiver.recvfrom(65536)
                wire.append(dict(direction='received-event',source=source,monotonic_ns=time.monotonic_ns(),hex=data.hex()))
                actual=data[16:].hex()
            except socket.timeout:actual=None
            check('multicast-stops-preserve-existing-unicast-event','2a',actual)
            # The provider switches regular UDP delivery at the number of
            # distinct client destinations, and switches back on Stop or expiry.
            def adaptive_subscribe(counter, destination, ttl=3):
                send(entry(6,service=4665,counter=counter,count=1,ttl=ttl), endpoint(destination))
                acknowledgements = [row for row in collect() if row['kind']==7 and row['service']==4665]
                if ttl:
                    check(f'adaptive-ACK-{counter}-{ttl}',[(counter,ttl)],[(row['counter'],row['ttl']) for row in acknowledgements])
            def samples(sock, seconds=.06):
                end=time.monotonic()+seconds;values=[]
                while time.monotonic()<end:
                    sock.settimeout(max(.001,end-time.monotonic()))
                    try: data, source=sock.recvfrom(65536)
                    except socket.timeout: break
                    wire.append(dict(direction='received-business',source=source,monotonic_ns=time.monotonic_ns(),hex=data.hex()))
                    if data[:4] == struct.pack('!HH',4665,32769): values.append(list(data[16:]))
                return values
            def adaptive_publish(value, expected):
                for sock in [receiver,redirect,multicast_receiver]: samples(sock,.01)
                provider_command({'Publish':dict(handle=adaptive_handle,payload=[value])})
                actual=[samples(sock) for sock in [receiver,redirect,multicast_receiver]]
                check(f'adaptive-fanout-{value}',expected,actual)
            adaptive_subscribe(8,receiver.getsockname()[1],ttl=30)
            adaptive_publish(81,[[[81]],[],[]])
            adaptive_subscribe(9,redirect.getsockname()[1],ttl=30)
            adaptive_publish(82,[[],[],[[82]]])
            adaptive_subscribe(9,redirect.getsockname()[1],ttl=0)
            adaptive_publish(83,[[[83]],[],[]])
            adaptive_subscribe(9,redirect.getsockname()[1],ttl=1)
            adaptive_publish(84,[[],[],[[84]]])
            time.sleep(1.05)
            adaptive_publish(85,[[[85]],[],[]])
            adaptive_subscribe(10,receiver.getsockname()[1],ttl=30)
            adaptive_publish(86,[[[86]],[],[]])
            adaptive_subscribe(8,receiver.getsockname()[1],ttl=0)
            adaptive_subscribe(10,receiver.getsockname()[1],ttl=0)
            # These option checks observe the unicast control socket. A Main
            # Phase reply may now be multicast after half a cycle. Refresh its
            # timer with a valid Find, then require a fresh unicast reply before
            # checking option policy; do not assume every Find is unicast.
            send(entry(0,ttl=0)); collect(seconds=.05)
            send(entry(0,ttl=0))
            check('find-preparation-fresh-unicast-offer',1,
                  sum(e['kind']==1 and e['service']==4660 for e in collect()))
            # Referenced endpoint types in Find are ignored even if semantically malformed.
            send(entry(0,count=1,ttl=0),option(4,b'\0\x01'))
            check('find-ignores-endpoint-options',1,sum(e['kind']==1 for e in collect()))
            send(entry(0,count=1),option(0x7e,b'\0'))
            check('find-unknown-mandatory-silent',0,sum(e['kind']==1 for e in collect()))
            send(entry(0,count=1),configuration)
            check('find-configuration-accepted',1,sum(e['kind']==1 for e in collect()))
            send(entry(0,count=1),malformed_configuration)
            check('find-malformed-configuration-silent',0,sum(e['kind']==1 for e in collect()))
            # Explicit SD endpoint is message-level, even when no Entry references it.
            send(entry(0),endpoint(redirect.getsockname()[1],kind=0x24))
            actual=collect(redirect)
            check('SD-endpoint-routes-reply',1,sum(e['kind']==1 for e in actual))
            collect()
            # A misplaced SD endpoint option is ignored; actual source receives reply.
            send(entry(0),option(0x7e,b'\x80')+endpoint(redirect.getsockname()[1],kind=0x24))
            check('misplaced-SD-endpoint-ignored',1,sum(e['kind']==1 for e in collect()))
            collect(redirect,seconds=.01)
            # Cross-IP-family SD identity is ignored, even in first position.
            ipv6_sd=option(0x26,b'\0'+socket.inet_pton(socket.AF_INET6,'::1')+bytes([0,17])+struct.pack('!H',redirect.getsockname()[1]))
            send(entry(0),ipv6_sd)
            check('IPv6-SD-endpoint-over-IPv4-ignored',1,sum(e['kind']==1 for e in collect()))
            send(entry(0),endpoint(redirect.getsockname()[1],kind=0x24)+endpoint(control.getsockname()[1],kind=0x24))
            check('only-first-SD-endpoint-used',1,sum(e['kind']==1 for e in collect(redirect)))
            collect()

            consumer = connect(tmp+'/ipc',process);apps.append(consumer)
            cs=request(consumer,None,1,{'Attach':dict(name='audit-consumer',config=config)})['Attached']['session']
            remote=dict(key,service_id=4661)
            request(consumer,cs,2,{'Use':dict(service=remote)})
            request(consumer,cs,3,{'Subscribe':dict(service=remote,events=[32769])})
            consumer.settimeout(.1)
            def observe():
                try:
                    while not stop.is_set():
                        try:event=recv(consumer).get('Event')
                        except socket.timeout:continue
                        if event:application.append(dict(monotonic_ns=time.monotonic_ns(),event=event))
                except (EOFError,OSError):pass
                except Exception as error:errors.append(repr(error))
            thread=threading.Thread(target=observe,daemon=True);thread.start()
            def states(start):
                return [row['event']['Subscription']['state'] for row in application[start:] if 'Subscription' in row['event']]
            def offer(opts=ep,ttl=3,count=1):
                send(entry(1,service=4661,count=count,ttl=ttl),opts)
            # Invalid Offer must not create a callable discovered service or Subscribe.
            offer(ep+option(0x7e,b'\0'),count=2)
            check('offer-unknown-mandatory-ignored',0,sum(e['kind']==6 for e in collect(seconds=.3)))
            offer(ep+configuration,count=2)
            check('offer-configuration-accepted',1,sum(e['kind']==6 for e in collect(seconds=.2)))
            # Clean any stale bad Offer from the baseline before starting ACK cases.
            offer(ep,ttl=0);collect(seconds=.05)
            multicast_port = port(socket.SOCK_DGRAM)
            multicast_ep = endpoint(multicast_port, kind=0x14, ip=group)
            conflicting_multicast_port = multicast_port + 1 if multicast_port < 65535 else multicast_port - 1
            ack_cases=[('ack-configuration-accepted',configuration,dict(count=1),False,'Active'),
                       ('ack-malformed-configuration-rejected',malformed_configuration,dict(count=1),False,'Rejected'),
                       ('ack-unknown-mandatory',option(0x7e,b'\0'),dict(count=1),False,'Rejected'),
                       ('ack-unknown-discardable',option(0x7e,b'\x80'),dict(count=1),False,'Active'),
                       ('ack-short-multicast-option',option(0x14,b'\0\x01'),dict(count=1),False,'Rejected'),
                       ('ack-invalid-multicast',endpoint(12345,kind=0x14,ip='127.0.0.1'),dict(count=1),False,'Rejected'),
                       ('ack-multicast-invalid-L4',endpoint(12345,kind=0x14,ip=group,protocol=6),dict(count=1),False,'Rejected'),
                       ('ack-unicast-option-forbidden',ep,dict(count=1),False,'Rejected'),
                       ('ack-identical-multicast-options',multicast_ep+multicast_ep,dict(count=2),False,'Active'),
                       ('ack-conflicting-multicast-options',multicast_ep+endpoint(conflicting_multicast_port,kind=0x14,ip=group),dict(count=2),False,'Rejected'),
                       ('ack-two-option-runs-shared',multicast_ep,dict(count=1,second=0,second_count=1),False,'Active'),
                       ('ack-multicast-transport-ignored',b'',dict(count=0),True,None),
                       ('nack-multicast-transport-ignored',b'',dict(count=0),True,None),
                       ('ack-valid-unicast',b'',dict(count=0),False,'Active')]
            for name,opts,references,multicast,expected in ack_cases:
                offer(ep,ttl=0);collect(seconds=.03)
                start=len(application)
                offer()
                incoming=collect(seconds=.3)
                subscriptions=[e for e in incoming if e['kind']==6 and e['service']==4661]
                assert subscriptions, (name,incoming,application)
                counter=subscriptions[-1]['counter']
                send(entry(7,service=4661,counter=counter,ttl=0 if name.startswith('nack-') else 3,**references),opts,multicast=multicast)
                time.sleep(.12)
                observed=states(start)
                final=next((s for s in reversed(observed) if s in ['Active','Rejected']),None)
                check(name,expected,final)
                if multicast:
                    send(entry(7,service=4661,counter=counter))
                    time.sleep(.12)
                    check('valid-ACK-after-'+name,'Active',next((s for s in reversed(states(start)) if s in ['Active','Rejected']),None))
            # A multicast-capable ACK does not retire the client's unicast
            # endpoint: n>1 providers can fall back when another client leaves.
            offer(ep,ttl=0);collect(seconds=.03);offer()
            incoming=collect(seconds=.3)
            subscriptions=[row for row in incoming if row['kind']==6 and row['service']==4661]
            assert subscriptions,incoming
            counter=subscriptions[-1]['counter']
            subscribe_wire=next(bytes.fromhex(row['hex']) for row in reversed(wire)
                if row['direction']=='received' and any(e['kind']==6 and e['service']==4661 for e in parse(bytes.fromhex(row['hex']))))
            entries_length=int.from_bytes(subscribe_wire[20:24],'big')
            options=subscribe_wire[28+entries_length:]
            assert options[2]==4 and options[9]==17,options.hex()
            client_endpoint=(socket.inet_ntoa(options[4:8]),int.from_bytes(options[10:12],'big'))
            send(entry(7,service=4661,counter=counter,count=1),endpoint(adaptive_port,kind=0x14,ip=adaptive_group))
            time.sleep(.15)
            def client_sample(value,destination,expected):
                start=len(application)
                data=struct.pack('!HHIHHBBBB',4661,32769,9,0,value,1,1,2,0)+bytes([value])
                receiver.sendto(data,destination)
                wire.append(dict(direction='sent-business',target=destination,monotonic_ns=time.monotonic_ns(),hex=data.hex()))
                deadline=time.monotonic()+(1 if expected else .15)
                while time.monotonic()<deadline:
                    notifications=[row['event']['Notification']['payload'] for row in application[start:]
                        if row['event'].get('Notification',{}).get('event')==32769]
                    if notifications: break
                    time.sleep(.01)
                check(f'adaptive-client-receives-{value}',expected,notifications)
            for value,destination in [(161,client_endpoint),(162,(adaptive_group,adaptive_port)),(163,client_endpoint)]:
                client_sample(value,destination,[[value]])
            offer();incoming=collect(seconds=.2)
            subscriptions=[row for row in incoming if row['kind']==6 and row['service']==4661]
            assert subscriptions,incoming
            send(entry(7,service=4661,counter=subscriptions[-1]['counter']))
            time.sleep(.12)
            client_sample(164,(adaptive_group,adaptive_port),[])
            client_sample(165,client_endpoint,[[165]])
            assert not errors,errors
            assert all(r['passed'] for r in results),[r for r in results if not r['passed']]
        finally:
            stop.set()
            for app in apps:app.close()
            for sock in [control,receiver,redirect,tcp_peer,multicast_receiver]:sock.close()
            if thread:thread.join(timeout=1)
            process.send_signal(signal.SIGINT);process.wait(timeout=8)
            for name,values in [('wire',wire),('results',results),('application',application)]:
                (output/(name+'.json')).write_text(json.dumps(values,indent=2)+'\n')
            assert process.returncode==0,process.returncode
    print(f'PASS {len(results)} independent SD cells: option/error policy, entry isolation, multicast filtering, ACK outcome and SD endpoint routing')


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path);args=parser.parse_args()
    if args.output:run(args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='sx-sd-evidence-') as tmp:run(pathlib.Path(tmp)/'run')
if __name__=='__main__':main()
