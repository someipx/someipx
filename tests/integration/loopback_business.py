"""Exercise two daemons with valid method calls, large events and Field updates."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import platform
import socket
import struct
import subprocess
import tempfile
import time
import math
import threading
from collections import Counter

from async_load import check_resource_bounds, close_app, resources
from lifecycle_health import connect
from network_smoke import ROOT, port, request, send, recv
from discovery_smoke import packet, reserve_udp
from sd_conformance import entry, parse

KEY = dict(domain='loopback', service_id=0x6a61, instance_id=1, major=1)
PATTERN = (bytes(range(251)) * 262)[:65536]


def config(provider, udp, tcp, receivers, sd=None):
    role = 'services' if provider else 'remote_services'
    text = f"""schema_version=1
[[domains]]
name="loopback"
interface="{'lo0' if platform.system() == 'Darwin' else 'lo'}"
address="127.0.0.1"
"""
    if sd is not None and provider:
        text += f'''tp_reassembly_timeout_ms=300
[domains.discovery]
local_port={sd}
target="239.255.43.75:{sd}"
'''
    text += f"""[[{role}]]
domain="loopback"
service_id=27233
instance_id=1
major=1
udp_port={udp}
tcp_port={tcp}
"""
    if provider:
        targets = [f'{{group=1,endpoint="127.0.0.1:{s.getsockname()[1]}"}}' for s in receivers]
        text += 'static_subscribers=[' + ','.join(targets) + ']\n'
    else:
        text += 'address="127.0.0.1"\n'
    for method, transport in [(1,'udp'), (2,'tcp'), (3,'udp'), (4,'udp'), (5,'udp')]:
        text += f'[[{role}.methods]]\nid={method}\ntransport="{transport}"\n'
        if method == 2 and sd is not None:
            # 8 SOME/IP bytes, 12 P04 header bytes and 64 business bytes.
            text += "e2e={profile='p04',data_id=2,data_length=672,max_delta_counter=1}\n"
        if method == 3:
            text += 'fire_and_forget=true\n'
    for event, group in [(0x8001,1), (0x8002,1), (0x8003,2), (0x8004,3)]:
        transport = 'tcp' if group == 2 else 'udp'
        text += f'[[{role}.events]]\nid={event}\ntransport="{transport}"\ngroups=[{group}]\n'
    return text + f'[[{role}.fields]]\nname="value"\ngetter=4\nsetter=5\nnotifier=32770\n'


def collect(sock, finished, check_fields):
    partial = {}
    complete = set()
    fields = set()
    field_count = 0
    while not finished.is_set():
        try:
            raw = sock.recv(2048)
        except socket.timeout:
            continue
        sid, event, length, client, session, pv, iv, kind, rc = struct.unpack('!HHIHHBBBB', raw[:16])
        assert (sid, length, client, pv, iv, rc) == (KEY['service_id'], len(raw)-8, 0, 1, 1, 0)
        if event == 0x8002:
            assert kind == 2 and raw[16:] in (b'\x07', b'*')
            if check_fields:
                # The initial Field is 7; each successful Setter alternates 42 and 7.
                assert raw[16:] == (b'*' if field_count % 2 else b'\x07'), (field_count, raw.hex())
            field_count += 1
            fields.add(raw[16:])
            continue
        assert (event, kind) == (0x8001, 0x22)
        word, = struct.unpack('!I', raw[16:20])
        offset, data = word & ~15, raw[20:]
        assert offset % 1392 == 0 and len(data) == min(1392, 65536-offset)
        assert bool(word & 1) == (offset+len(data) < 65536)
        chunks = partial.setdefault(session, {})
        assert offset not in chunks
        chunks[offset] = data
        if len(chunks) == 48:
            body = b''.join(chunks[i] for i in sorted(chunks))
            generation, sequence = struct.unpack('!QQ', body[:16])
            assert generation == 1 and sequence not in complete and body[16:] == PATTERN[16:]
            complete.add(sequence)
            del partial[session]
        # Do not retain incomplete UDP notifications indefinitely in a long run.
        if len(partial) > 8:
            del partial[next(iter(partial))]
    assert complete and fields == {b'\x07', b'*'}, (len(complete), fields)
    return complete, field_count


def network_samples(sock, udp, tcp, sd, sequence):
    # A single peer, one protocol rejection at a time, on this fixture only.
    # Confirm the response is an empty protocol error, never a business reply.
    addr = ('127.0.0.1', udp)
    header = struct.pack('!HHIHHBBBB', KEY['service_id'], 1, 8, 0x41, 1, 2, 1, 0, 0)
    sock.sendto(header, addr)
    raw, source = sock.recvfrom(256)
    assert source == addr and raw == header[:12] + bytes([1, 1, 0x81, 7]), (source, raw.hex())
    sock.sendto(header[:7], addr)
    sock.sendto(bytes.fromhex('ffff8100'), ('127.0.0.1', sd))
    # A subscription referencing one absent option must yield a NACK.
    subscribe = entry(6, service=KEY['service_id'], count=1)
    sock.sendto(packet(subscribe, session=sequence), ('127.0.0.1', sd))
    nack, source = sock.recvfrom(256)
    assert source == ('127.0.0.1', sd) and parse(nack) == [
        dict(kind=7, service=KEY['service_id'], counter=3, ttl=0)], (source, nack.hex())
    with socket.create_connection(('127.0.0.1', tcp), timeout=1) as stream:
        stream.sendall(header[:7])


def crc32_p4(data):
    crc = 0xffffffff
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xc8df352f if crc & 1 else 0)
    return crc ^ 0xffffffff

def p04_protect(prefix, data_id, counter, body):
    total_len = len(prefix) + 12 + len(body)
    head_no_crc = struct.pack('!HHI', total_len, counter & 0xffff, data_id)
    crc = crc32_p4(prefix + head_no_crc + body)
    return head_no_crc + struct.pack('!I', crc) + body

def p04_verify(prefix, data_id, expected_counter, protected):
    assert len(protected) >= 12, len(protected)
    total_len, counter, got_id, got_crc = struct.unpack('!HHII', protected[:12])
    body = protected[12:]
    assert total_len == len(prefix) + len(protected), (total_len, len(prefix) + len(protected))
    assert got_id == data_id and counter == (expected_counter & 0xffff), (got_id, counter, expected_counter)
    assert got_crc == crc32_p4(prefix + protected[:8] + body)
    return body

def run(duration, burst, consumer_daemon, provider_daemon, network_check=False):
    with tempfile.TemporaryDirectory(prefix='sx-biz-') as tmp, ExitStack() as stack:
        tmp = Path(tmp)
        bindir = ROOT/'target/debug'
        def launch(args):
            p = subprocess.Popen(args)
            def stop():
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=8)
            stack.callback(stop)
            return p
        receivers = []
        for _ in range(4 if burst else 1):
            rx = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            receivers.append(rx)
            rx.bind(('127.0.0.1', 0))
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024*1024)
            rx.settimeout(.1)
        udp_lease, udp = reserve_udp()
        stack.enter_context(udp_lease)
        tcp = port(socket.SOCK_STREAM)
        sd = probe = None
        if network_check:
            sd_lease, sd = reserve_udp()
            probe = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            probe.bind(('127.0.0.1', 0))
            probe.settimeout(1)
            sd_lease.close()
        udp_lease.close()
        daemons = []
        for name in ('provider','consumer'):
            cfg, path = tmp/(name+'.toml'), tmp/(name+'.sock')
            cfg.write_text(config(name == 'provider', udp, tcp, receivers, sd))
            p = launch([provider_daemon if name == 'provider' else consumer_daemon, '--socket', path])
            connect(str(path), p).close()
            daemons.append((p, path))
            if name == 'provider':
                provider = launch([bindir/'examples/network_acceptance', name, path, cfg,
                                   tmp/'provider.json',tmp/'stop','sustained','1'])
                deadline = time.monotonic()+8
                while not (tmp/'provider.status').exists():
                    assert provider.poll() is None and time.monotonic()<deadline, 'provider readiness'
                    time.sleep(.02)
        def snapshot(p, path):
            assert p.poll() is None, (p.pid, p.returncode)
            result = json.loads(subprocess.check_output([bindir/'someipxctl','--socket',path,'status'],timeout=5))
            value = result['Ok']['Snapshot']['value']
            check_resource_bounds(value)
            return value
        observer = connect(str(path),p)
        stack.callback(close_app, observer)
        observer_session = request(observer,None,1,{'Attach':{'name':'steady-config','config':cfg.read_text()}})['Attached']['session']
        request(observer,observer_session,2,{'Use':{'service':KEY}})
        workload = [(1,64),(1,65536),(2,64),(5,1)] + ([(1,65536)]*7 if burst else [])
        ready = threading.Barrier(len(workload)+1, timeout=8)
        finished = threading.Event()
        start = threading.Event()
        def calls(client, method, size):
            stream = connect(str(path), p)
            try:
                stream.settimeout(4)
                attached = request(stream,None,1,{'Attach':{'name':f'client-{client}','config':cfg.read_text()}})['Attached']
                session = attached['session']
                e2e_cid = attached['e2e_client_ids'].get(KEY['domain'], attached['local_client_id'])
                request(stream,session,2,{'Use':{'service':KEY}})
                ready_by = time.monotonic()+3
                seq = 2
                while True:
                    seq += 1
                    state = request(stream,session,seq,'Snapshot')['Snapshot']['value']
                    if any(row['discovered'] and row['domain_online'] for row in state['objects']['services']):
                        break
                    assert time.monotonic()<ready_by, state['objects']
                    time.sleep(.01)
                ready.wait()
                assert start.wait(3)
                count = 0
                samples, errors = [], Counter()
                while time.monotonic()<until and not finished.is_set():
                    body = bytes([42 if count%2 == 0 else 7]) if method == 5 else struct.pack('!QQ',client,count)+PATTERN[16:size]
                    ident = seq+1+count
                    sent = time.monotonic_ns()
                    wire_prefix = None
                    payload = body
                    if method == 2 and sd is not None:
                        session_id = (count % 0xffff) + 1
                        wire_prefix = struct.pack('!HHBBBB', e2e_cid, session_id, 1, KEY['major'], 0, 0)
                        payload = p04_protect(wire_prefix, 2, count, body)
                    call_fields = dict(service=KEY,method=method,payload=payload,timeout_ms=1000,fire_and_forget=False)
                    if wire_prefix is not None:
                        call_fields['wire_prefix'] = wire_prefix
                    send(stream,dict(session=session,id=ident,command={'Call':call_fields}))
                    while True:
                        msg = recv(stream).get('Result')
                        if msg and msg['id']==ident:
                            break
                    elapsed = (time.monotonic_ns()-sent)//1000
                    result = msg['result']
                    if 'Err' in result:
                        error = result['Err']['code']
                        assert burst and method == 1 and size==65536 and error in ('Timeout','ResourceExhausted'),result
                        errors[error] += 1
                    elif result['Ok']['Response']['return_code'] != 0:
                        response = result['Ok']['Response']
                        assert burst and size==65536 and (response['message_type'],response['return_code']) == (129,4), response
                        errors['E_NOT_READY'] += 1
                    else:
                        response = result['Ok']['Response']
                        assert response['message_type']==128
                        if method == 2 and sd is not None:
                            reply_prefix = response['wire_prefix']
                            decoded = p04_verify(reply_prefix, 2, count, bytes(response['payload']))
                            assert decoded == body
                        else:
                            assert bytes(response['payload'])==body
                        if burst: samples.append(elapsed)
                    count += 1
                assert count
                return count, samples, errors
            finally:
                close_app(stream)
        baseline = [resources(d.pid)['rss_kib'] for d, _ in daemons]
        peak = baseline.copy()
        sample_rounds = 0
        def sequence():
            return json.loads((tmp/'provider.status').read_text())['sequence']
        with ThreadPoolExecutor(max_workers=len(receivers)+len(workload)) as pool:
            events = [pool.submit(collect,rx,finished,network_check) for rx in receivers]
            work = [pool.submit(calls,i,m,n) for i,(m,n) in enumerate(workload)]
            try:
                # Release all clients against the same measurement interval.
                ready.wait()
                first = sequence()+1
                started = time.monotonic()
                until = started + duration
                next_probe = started
                start.set()
                while time.monotonic() < until:
                    for task in work + events:
                        if task.done():
                            task.result()  # Fail now rather than after a long measurement.
                    if network_check and time.monotonic() >= next_probe:
                        network_samples(probe, udp, tcp, sd, sample_rounds+1)
                        if sample_rounds == 0:
                            # Simulate losing the last fragment of just one call.
                            fragment = struct.pack('!HHIHHBBBBI', KEY['service_id'], 1,
                                                   28, 0x41, 2, 1, 1, 0x20, 0x0, 1) + bytes(16)
                            probe.sendto(fragment, ('127.0.0.1', udp))
                        sample_rounds += 1
                        last_probe = time.monotonic()
                        next_probe = last_probe + .25
                    for i,(daemon,sockpath) in enumerate(daemons):
                        peak[i] = max(peak[i],resources(daemon.pid)['rss_kib'])
                        if network_check:
                            assert peak[i]-baseline[i] < 64*1024, (i, peak[i], baseline[i])
                        snapshot(daemon,sockpath)
                    time.sleep(.05)
                elapsed = time.monotonic() - started
                last = sequence()
                rows = [task.result() for task in work]
                # Verify that the client side can issue a fresh, full-sized call
                # after a burst, including when it experienced a TP timeout.
                recovery = connect(str(path),p)
                try:
                    session=request(recovery,None,1,{'Attach':{'name':'recovery','config':cfg.read_text()}})['Attached']['session']
                    request(recovery,session,2,{'Use':{'service':KEY}})
                    reply=request(recovery,session,3,{'Call':dict(service=KEY,method=1,payload=PATTERN,timeout_ms=3000,fire_and_forget=False)})['Response']
                    assert reply['return_code']==0 and bytes(reply['payload'])==PATTERN
                finally:
                    close_app(recovery)
            finally:
                finished.set()
            # Count only whole publication intervals, excluding buffered startup events.
            expected = set(range(first,last+1))
            assert expected
            received = [f.result() for f in events]
            deliveries = [len(completed & expected) for completed, _ in received]
            assert all(deliveries)
        attempts = sum(row[0] for row in rows)
        errors = sum((row[2] for row in rows),Counter())
        data = dict(attempts=attempts,completed=attempts-sum(errors.values()),errors=errors,
                    calls=[r[0] for r in rows],events_per_target=len(expected),delivered=deliveries,
                    rss_peak_kib=peak,recovery_bytes=len(PATTERN))
        if burst:
            tp_rows = [row for row, spec in zip(rows, workload) if spec == (1,65536)]
            assert all(times for _, times, _ in tp_rows), 'large UDP caller made no progress'
            samples = sorted(t for _, times, _ in tp_rows for t in times)
            data['tp_attempts'] = sum(count for count, _, _ in tp_rows)
            data['tp_completed'] = len(samples)
            data['tp_rtt_us']={f'p{q}':samples[math.ceil(len(samples)*q/100)-1] for q in [50,95,99]}
        if network_check:
            assert sample_rounds and deliveries == [len(expected)], (sample_rounds, deliveries, expected)
            field_count = received[0][1]
            assert field_count == data['calls'][3]+1, (field_count, data['calls'])
            data['field_notifications'] = field_count
            # Wait with endpoints still deployed: closing the provider could
            # otherwise hide a reassembly that never expired while idle.
            time.sleep(max(0, last_probe + .300 - time.monotonic()))
            deadline = time.monotonic()+3
            while True:
                live = [snapshot(*d) for d in daemons]
                held = [[c['datagram_retained_bytes'] for c in v['connections']['active']
                         if c['datagram_retained_bytes'] is not None] for v in live]
                expired = [r for r in live[0]['connections']['recent_tp_failures']
                           if (r['reason'],r['peer'],r['client_id'],r['session_id']) ==
                           ('inactivity_timeout',f'127.0.0.1:{probe.getsockname()[1]}',0x41,2)]
                if expired and all(held) and not any(map(any,held)) and not any(v['pending_calls'] for v in live):
                    break
                assert time.monotonic() < deadline, (held, expired)
                time.sleep(.05)
            data.update(sample_rounds=sample_rounds, duration_seconds=elapsed,
                        rss_baseline_kib=baseline, live_datagram_bytes=held)
        close_app(observer)
        (tmp/'stop').touch()
        assert provider.wait(timeout=8) == 0
        deadline = time.monotonic()+6
        if network_check:
            served = json.loads((tmp/'provider.json').read_text())
            assert served['rr_received'] == sum(data['calls'][:3])+1 and served['ff_received'] == 0, served
        while True:
            snapshots = [snapshot(*d) for d in daemons]
            final = [{k: v[k] for k in ('applications','resources','pending_calls')} for v in snapshots]
            if not any(any(row.values()) for row in final):
                data['after_exit'] = final
                break
            assert time.monotonic()<deadline, ('resources did not drain', final)
            time.sleep(.05)
        print('PASS loopback business',json.dumps(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--duration',type=int,default=2)
    parser.add_argument('--daemon', type=Path, default=ROOT/'target/debug/someipxd', help='daemon used on both sides of the loopback measurement')
    parser.add_argument('--provider-daemon', type=Path, help='override just the provider daemon to isolate its sending path')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--network-check',action='store_true',help='check protocol rejection and recovery during protected loopback traffic')
    mode.add_argument('--burst',action='store_true',help='eight concurrent large callers and four UDP event endpoints')
    args = parser.parse_args()
    if not 1 <= args.duration <= 3600:
        parser.error('duration must be 1..3600 seconds')
    run(args.duration, args.burst, args.daemon.resolve(), (args.provider_daemon or args.daemon).resolve(), args.network_check)
