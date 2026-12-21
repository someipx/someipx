"""Execute one catalog entry against a running loopback deployment."""
import json
import socket
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from select import select
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wire
from client import activation, secondary_profile
from discovery import Discovery, HOST
from methods import Peer, lifecycle, read_tcp


def cases(selected):
    rows = json.loads(Path(__file__).with_name('ets_cases.json').read_text())
    ids = [row['id'] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate catalog ID')
    requested = {item for group in selected for item in group.split(',')}
    if requested - set(ids):
        raise ValueError('unknown case: ' + ', '.join(sorted(requested - set(ids))))
    return [row for row in rows if not requested or row['id'] in requested]


INITIAL = {0x8005: b'\x01', 0x8006: b'\x07', 0x8007: b'\0\0\0\x02\x01\x02'}


def check_vectors(params, sd, notices):
    ep = wire.ipv4_option(*notices.getsockname())
    subscribed = False
    for vector in params['datagrams']:
        port = notices.getsockname()[1]
        raw = bytes.fromhex(vector['hex'].replace('{port}', f'{port:04x}')
                            .replace('{second_port}', f'{port ^ 1:04x}'))
        sd.seq = int.from_bytes(raw[10:12], 'big')
        sd.record['requests'].append(raw.hex())
        sd.net.sendto(raw, (HOST, sd.sd))
        if vector['response'] == 'silence':
            if select([sd.net], [], [], .25)[0]:
                unexpected = sd.net.recv(65535)
                sd.record['replies'].append(unexpected.hex())
                raise AssertionError('unexpected SD response')
        else:
            _, entry = sd.receive(sd.net, lambda e: e['type'] == 7)
            assert (entry['service'], entry['instance'], entry['major'], entry['eventgroup'],
                    entry['ttl']) == (257, 1, 1, 5, 3 if vector['response'] == 'ack' else 0)
            if vector['response'] == 'ack' and not subscribed:
                sd.initial(notices, INITIAL)
                subscribed = True
    if subscribed:
        sd.subscription([ep], ttl=0)
    sd.subscription([ep])
    sd.initial(notices, INITIAL)
    sd.subscription([ep], ttl=0)


def wait_tcp_ready(ctl, ipc, stream, timeout=3.0):
    """Wait until the daemon has accepted and registered this inbound TCP socket."""
    local_addr = stream.getsockname()
    peer = f'{local_addr[0]}:{local_addr[1]}'
    deadline = monotonic() + timeout
    last_summary = {}
    while monotonic() < deadline:
        raw = subprocess.check_output([str(ctl), '--socket', str(ipc), 'status'], timeout=5)
        connections = json.loads(raw)['Ok']['Snapshot']['value']['connections']
        active = connections['active']
        if any(c.get('role') == 'inbound' and c.get('transport') == 'tcp'
               and c.get('state') == 'ready' and c.get('peer') == peer for c in active):
            return
        last_summary = dict(
            active_count=connections.get('active_count'),
            truncated=connections.get('truncated'),
            inbound_tcp=[(c.get('peer'), c.get('state'), c.get('error_kind')) for c in active
                         if c.get('role') == 'inbound' and c.get('transport') == 'tcp'],
            listeners=[(c.get('local'), c.get('transport'), c.get('state'), c.get('error_kind')) for c in active
                       if c.get('role') == 'listener'],
            recent_closed=[(c.get('role'), c.get('transport'), c.get('peer'), c.get('state'), c.get('error_kind'))
                           for c in connections.get('recent_closed', [])[-6:]],
        )
        sleep(0.01)
    try:
        peek = stream.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        stream_state = 'eof' if peek == b'' else f'data({len(peek)})'
    except BlockingIOError:
        stream_state = 'open_idle'
    except OSError as exc:
        stream_state = f'err({exc!r})'
    raise TimeoutError(
        f'daemon did not register inbound TCP peer {peer} within {timeout}s '
        f'(stream={stream_state}, connections={last_summary})'
    )


def execute(case, ports, ctl, ipc, exchanges, wrap_peer=None):
    number = int(case['id'][-3:])
    action, params = case['action'], case['input']
    udp, tcp, sd_port = ports
    with ExitStack() as stack:
        def datagram():
            return stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        net = datagram()
        net.bind((HOST, 30492 if number in (41, 50) else 0))
        net.connect((HOST, udp))
        net.settimeout(3)
        stream = stack.enter_context(socket.create_connection((HOST, tcp), timeout=3))
        peer = Peer(net, stream, exchanges)
        if action == 'e2e_echo':
            peer.e2e_echo(number, params)
            return
        if action == 'method':
            probes = [(v['method'], bytes.fromhex(v['request']),
                       None if v['reply'] is None else bytes.fromhex(v['reply'])) for v in params['probes']]
            peer.exchange(number, probes, single_datagram=params.get('batch', False),
                          transport=case.get('transport', '').upper() or None)
            return
        if action == 'header':
            row = dict(transport='UDP', requests=[params['request']], replies=[])
            exchanges.append(row)
            net.send(bytes.fromhex(params['request']))
            net.settimeout(.4 if params['silence_allowed'] else 2)
            try:
                row['replies'].append(net.recv(65535).hex())
            except socket.timeout:
                if not params['silence_allowed']:
                    raise
            else:
                assert row['replies'] == [params['reply']], row
            peer.session = 1
            peer.exchange(number, [(8, b'A', b'A')])
            return

        sd = Discovery(stack, sd_port, exchanges, net=wrap_peer)
        sd.start(number)
        # Registration has completed locally. Wait for the advertised network endpoints
        # before checking subscriptions, withdrawals, or the absence of a reply.
        sd.offer(sd.broadcast, udp, tcp)
        notices = datagram()
        notices.bind((HOST, 0))
        if action == 'field':
            getter, setter = params['getter'], params['setter']
            first, value = (bytes.fromhex(params[k]) for k in ('initial', 'value'))
            group = 2 if getter == 42 else 5
            options = [wire.ipv4_option(*notices.getsockname())]
            if group == 2:
                wait_tcp_ready(ctl, ipc, stream)
                options.append(wire.ipv4_option(*stream.getsockname(), protocol=6))
            sd.subscription(options, group=group)
            sd.initial(notices, INITIAL)
            if group == 2:
                raw = read_tcp(stream)
                sd.record['replies'].append(raw.hex())
                assert wire.decode(raw).payload == first
            event = {38:0x8006, 40:0x8007, 42:0x8008}[getter]
            for probe in [(getter,b'',first), (setter,value,value), (getter,b'',value)]:
                changing = probe[0] == setter
                peer.exchange(number, [probe], notification=(event,value) if changing and group==2 else None)
                if changing and group!=2:
                    sd.initial(notices,{event:value})
            peer.exchange(number, [(setter, value+b'x', None)])
            peer.exchange(number, [(getter, b'', value)])
            peer.exchange(number, [(setter, first, first)],
                          notification=(event,first) if group==2 else None)
            if group != 2:
                sd.initial(notices,{event:first})
            peer.exchange(number, [(getter,b'',first)])
            sd.subscription(options, group=group, ttl=0)
        elif action == 'sd_vector':
            check_vectors(params, sd, notices)
        elif action == 'session_wrap':
            sd.session_wrap(params['find_count'], udp, tcp)
        elif action == 'offer_sequence':
            a, b = [sd.offer(sd.broadcast, udp, tcp) for _ in range(2)]
            assert a and b == a % 65535 + 1, (a,b)
        elif action == 'find':
            sd.check_find(params, udp, tcp)
        elif action == 'flag_zero':
            sd.flag_zero(udp, tcp)
        elif action == 'address':
            sd.address(number, stack)
        elif action == 'multiple_groups':
            wait_tcp_ready(ctl, ipc, stream)
            sd.multiple_groups(notices, stream, read_tcp)
        elif action == 'reboot_history':
            sd.reboot_history(notices, INITIAL)
        elif action == 'reboot_events':
            wait_tcp_ready(ctl, ipc, stream)
            sd.reboot_events(notices, stream, read_tcp, net, INITIAL)
        elif action == 'reject_subscription':
            sd.reject_subscription(params, notices, stream)
        elif action == 'subscribe':
            if number in (86, 173):
                wait_tcp_ready(ctl, ipc, stream)
            sd.subscribe_case(number, notices, stream, read_tcp, INITIAL)
        elif action == 'event':
            if params['group'] == 2:
                wait_tcp_ready(ctl, ipc, stream)
            multicast = None
            if params['group']==6:
                multicast = datagram()
                multicast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                multicast.bind(('239.255.43.72', udp))
                multicast.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                     socket.inet_aton('239.255.43.72') + socket.inet_aton(HOST))
            sd.event_case(number, params, notices, stream, read_tcp, net, multicast, INITIAL)
        elif action == 'client':
            if 'deployment' in case:
                secondary_profile(number,case['deployment'],sd,peer,stack,str(ctl),str(ipc))
            else:
                activation(number,sd,peer)
        elif action == 'lifecycle':
            lifecycle(number, peer, sd, stack)
        else:
            raise ValueError(action)
        sd.record['result'] = case.get('verdict','PASS')
