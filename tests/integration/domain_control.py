#!/usr/bin/env python3
"""Verify privileged domain pause/resume isolation (SD StopOffer/StopSubscribe) and admin auth."""
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import tempfile
import time

from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request
from sd_conformance import endpoint, entry, parse
from sd_multicast import multicast_peer, sd_endpoint, unicast_peer


def pick_port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_socket(path, proc):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f'someipxd exited early with code {proc.returncode}')
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise AssertionError(f'socket {path} did not appear')


def sd_packet(entries, options=b'', session=1):
    payload = b'\xc0\x00\x00\x00' + struct.pack('!I', len(entries)) + entries + struct.pack('!I', len(options)) + options
    return struct.pack('!HHIHHBBBB', 0xffff, 0x8100, len(payload) + 8, 0, session, 1, 1, 2, 0) + payload


def offer_entry(service_id, instance_id=1, major=1, minor=0, ttl=3, option_count=2):
    return (
        bytes([1, 0, 0, option_count << 4])
        + struct.pack('!HHB', service_id, instance_id, major)
        + ttl.to_bytes(3, 'big')
        + struct.pack('!I', minor)
    )


def sub_ack_entry(service_id, instance_id=1, major=1, ttl=3, group=1):
    return (
        bytes([7, 0, 0, 0])
        + struct.pack('!HHB', service_id, instance_id, major)
        + ttl.to_bytes(3, 'big')
        + struct.pack('!BBH', 0, 0, group)
    )


def wait_sd_entry(sock, kind, service_id, ttl_positive, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data, _ = sock.recvfrom(65536)
        except socket.timeout:
            continue
        for item in parse(data):
            if item['kind'] == kind and item['service'] == service_id:
                if (item['ttl'] > 0) == ttl_positive:
                    return data
    raise AssertionError(
        f'did not observe SD kind={kind} service={hex(service_id)} ttl_positive={ttl_positive}'
    )


def send_udp_rpc(client_sock, target_addr, service_id, method_id, session_id, payload):
    header = struct.pack(
        '!HHIHHBBBB',
        service_id,
        method_id,
        len(payload) + 8,
        0x1234,
        session_id,
        1,
        1,
        0x00,  # REQUEST
        0x00,
    )
    client_sock.sendto(header + payload, target_addr)


def wait_udp_rpc_reply(client_sock, provider_sock, psess, operation_id, key, session_id, payload, timeout=2.0):
    deadline = time.monotonic() + timeout
    provider_sock.settimeout(timeout)
    client_sock.settimeout(timeout)
    token = None
    while time.monotonic() < deadline:
        m = recv(provider_sock)
        if 'Event' in m and 'Invocation' in m['Event']:
            inv = m['Event']['Invocation']
            if inv['service'] == key and bytes(inv['payload']) == payload:
                token = inv['token']
                break
    assert token is not None, f'provider did not receive invocation for {key}'
    # Continue the provider session's operation sequence. Masked clock values
    # wrap every 2.15 seconds and can fall outside the IPC replay window.
    request(provider_sock, psess, operation_id, {
        'Reply': {
            'confirm': True,
            'token': token,
            'message_type': 0x80,
            'return_code': 0,
            'payload': list(payload),
        }
    })
    while time.monotonic() < deadline:
        data, _ = client_sock.recvfrom(65536)
        svc, method, _length, _cid, sid, _pv, _iv, mt, rc = struct.unpack('!HHIHHBBBB', data[:16])
        if svc == key['service_id'] and method == 1 and sid == session_id:
            assert mt == 0x80 and rc == 0 and data[16:] == payload, (mt, rc, data[16:])
            return
    raise AssertionError(f'UDP client did not receive reply for {key}')


def main():
    daemon = str(ROOT / 'target/debug/someipxd')
    ctl = str(ROOT / 'target/debug/someipxctl')
    interface = 'lo0' if os.uname().sysname == 'Darwin' else 'lo'
    with tempfile.TemporaryDirectory(prefix='sx-domctl-') as temp:
        tmp = pathlib.Path(temp)
        # Part 1: Privilege isolation with --admin-uid 0 (when running non-root).
        if os.geteuid() != 0:
            s_uid = str(tmp / 'uid.sock')
            p_uid = subprocess.Popen(
                [daemon, '--socket', s_uid, '--admin-uid', '0', '--workers', '1', '--log-console'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                wait_socket(s_uid, p_uid)
                denied_pause = subprocess.run([ctl, '--socket', s_uid, 'domain', 'pause', 'dom_a'], capture_output=True, text=True)
                assert denied_pause.returncode != 0 and 'NotOwner' in denied_pause.stderr, denied_pause
                denied_reload = subprocess.run([ctl, '--socket', s_uid, 'security', 'reload'], capture_output=True, text=True)
                assert denied_reload.returncode != 0 and 'NotOwner' in denied_reload.stderr, denied_reload
                ok_status = subprocess.run([ctl, '--socket', s_uid, 'status'], capture_output=True, text=True)
                assert ok_status.returncode == 0, ok_status
                print('PASS --admin-uid rejects unauthorized admin writes while keeping status readable')
            finally:
                p_uid.send_signal(signal.SIGINT)
                p_uid.wait(timeout=8)
                assert p_uid.returncode == 0

        # Part 2: One daemon with two SD domains (dom_a, dom_b) and independent peers.
        sd_a_mcast = multicast_peer(group='239.255.43.82')
        sd_a_port = sd_a_mcast.getsockname()[1]
        sd_a_mcast.settimeout(0.2)
        sd_b_mcast = multicast_peer(group='239.255.43.83')
        sd_b_port = sd_b_mcast.getsockname()[1]
        sd_b_mcast.settimeout(0.2)
        ctrl_a = unicast_peer(exclude_ports=(sd_a_port, sd_b_port))
        ctrl_a.settimeout(0.2)
        peer_a_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer_a_udp.bind(('127.0.0.1', 0))
        peer_a_udp.settimeout(0.4)
        peer_b_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer_b_udp.bind(('127.0.0.1', 0))
        peer_b_udp.settimeout(0.4)
        port_a = pick_port(socket.SOCK_DGRAM)
        port_b = pick_port(socket.SOCK_DGRAM)

        sock = str(tmp / 'd1.sock')
        admin_sock = str(tmp / 'd1-admin.sock')
        cfg = tmp / 'd1.toml'
        cfg.write_text(f'''schema_version = 1
[[domains]]
name = "dom_a"
interface = "{interface}"
address = "127.0.0.1"
[domains.discovery]
local_port = {sd_a_port}
target = "239.255.43.82:{sd_a_port}"
[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 0
cyclic_offer_ms = 300
[[domains]]
name = "dom_b"
interface = "{interface}"
address = "127.0.0.1"
[domains.discovery]
local_port = {sd_b_port}
target = "239.255.43.83:{sd_b_port}"
[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 0
cyclic_offer_ms = 300
[[services]]
domain = "dom_a"
service_id = 0x2101
instance_id = 1
major = 1
udp_port = {port_a}
[[services.methods]]
id = 1
transport = "udp"
[[remote_services]]
domain = "dom_a"
service_id = 0x2103
instance_id = 1
major = 1
groups = [1]
[[remote_services.events]]
id = 0x8001
transport = "udp"
groups = [1]
[[services]]
domain = "dom_b"
service_id = 0x2102
instance_id = 1
major = 1
udp_port = {port_b}
[[services.methods]]
id = 1
transport = "udp"
''')
        log = (tmp / 'd1.log').open('w+')
        proc = subprocess.Popen(
            [daemon, '--socket', sock, '--admin-socket', admin_sock, '--config', str(cfg), '--workers', '2', '--log-console'],
            stdout=log, stderr=log,
        )
        app = adm = None
        try:
            wait_socket(sock, proc)
            wait_socket(admin_sock, proc)

            # Admin commands on business socket must be rejected when --admin-socket is configured.
            denied_bus = subprocess.run([ctl, '--socket', sock, 'domain', 'pause', 'dom_a'], capture_output=True, text=True)
            assert denied_bus.returncode != 0 and 'NotOwner' in denied_bus.stderr, denied_bus
            # Application Attach on admin socket must be rejected.
            adm = socket.socket(socket.AF_UNIX)
            adm.settimeout(5)
            adm.connect(admin_sock)
            send(adm, {'id': 1, 'session': None, 'command': {'Attach': {'name': 'rogue', 'config': 'schema_version=1\n'}}})
            r = recv(adm)
            assert r['Result']['result']['Err']['code'] == 'NotOwner', r
            adm.close()
            adm = None
            print('PASS --admin-socket isolates admin commands from business socket and rejects Attach')

            key_a = dict(domain='dom_a', service_id=0x2101, instance_id=1, major=1)
            key_a_remote = dict(domain='dom_a', service_id=0x2103, instance_id=1, major=1)
            key_b = dict(domain='dom_b', service_id=0x2102, instance_id=1, major=1)
            app = connect(sock, proc)
            sess = request(app, None, 1, {'Attach': {'name': 'app', 'config': cfg.read_text()}})['Attached']['session']
            request(app, sess, 2, {'RegisterMethod': {'service': key_a, 'method': 1}})
            request(app, sess, 3, {'Provide': {'service': key_a}})
            request(app, sess, 4, {'Use': {'service': key_a_remote}})
            request(app, sess, 5, {'Subscribe': {'service': key_a_remote, 'events': [0x8001]}})
            request(app, sess, 6, {'RegisterMethod': {'service': key_b, 'method': 1}})
            request(app, sess, 7, {'Provide': {'service': key_b}})

            # Wait for Offers from both domains.
            wait_sd_entry(sd_a_mcast, 1, 0x2101, True)
            wait_sd_entry(sd_b_mcast, 1, 0x2102, True)

            # Peer A offers remote service 0x2103 so dom_a sends SubscribeEventgroup.
            opts_a = endpoint(peer_a_udp.getsockname()[1], protocol=17) + sd_endpoint(ctrl_a)
            ctrl_a.sendto(sd_packet(offer_entry(0x2103, ttl=5), opts_a, session=1), ('127.0.0.1', sd_a_port))
            wait_sd_entry(ctrl_a, 6, 0x2103, True)
            ctrl_a.sendto(sd_packet(sub_ack_entry(0x2103, ttl=5, group=1), session=2), ('127.0.0.1', sd_a_port))

            # Verify live UDP RPC on both domains.
            send_udp_rpc(peer_a_udp, ('127.0.0.1', port_a), 0x2101, 1, 1, b'a-init')
            wait_udp_rpc_reply(peer_a_udp, app, sess, 8, key_a, 1, b'a-init')
            send_udp_rpc(peer_b_udp, ('127.0.0.1', port_b), 0x2102, 1, 1, b'b-init')
            wait_udp_rpc_reply(peer_b_udp, app, sess, 9, key_b, 1, b'b-init')

            # Drain any stale buffered SD frames before pause.
            for s in (sd_a_mcast, ctrl_a):
                try:
                    while True:
                        s.recvfrom(65536)
                except socket.timeout:
                    pass

            # Pause dom_a -> StopOffer(0x2101) AND StopSubscribe(0x2103) must be flushed.
            res = subprocess.run([ctl, '--socket', admin_sock, 'domain', 'pause', 'dom_a'], capture_output=True, text=True, check=True)
            assert json.loads(res.stdout)['status'] == 'ok'
            wait_sd_entry(sd_a_mcast, 1, 0x2101, False)
            wait_sd_entry(ctrl_a, 6, 0x2103, False)
            status = json.loads(subprocess.run([ctl, '--socket', admin_sock, 'status'], capture_output=True, text=True, check=True).stdout)
            assert 'dom_a' in status['Ok']['Snapshot']['value']['objects']['paused_domains'], status

            # dom_a UDP RPC gets no reply while paused; dom_b continues uninterrupted.
            send_udp_rpc(peer_a_udp, ('127.0.0.1', port_a), 0x2101, 1, 2, b'a-paused')
            peer_a_udp.settimeout(0.4)
            try:
                peer_a_udp.recvfrom(65536)
                raise AssertionError('paused dom_a must not reply to UDP RPC')
            except socket.timeout:
                pass
            send_udp_rpc(peer_b_udp, ('127.0.0.1', port_b), 0x2102, 1, 2, b'b-while-a-paused')
            wait_udp_rpc_reply(peer_b_udp, app, sess, 10, key_b, 2, b'b-while-a-paused')
            print('PASS pausing dom_a emits StopOffer & StopSubscribe, stops RPC, and leaves dom_b uninterrupted')

            # Resume dom_a -> fresh Offer(0x2101), re-subscribe to 0x2103, and RPC recovery.
            res = subprocess.run([ctl, '--socket', admin_sock, 'domain', 'resume', 'dom_a'], capture_output=True, text=True, check=True)
            assert json.loads(res.stdout)['status'] == 'ok'
            wait_sd_entry(sd_a_mcast, 1, 0x2101, True)
            ctrl_a.sendto(sd_packet(offer_entry(0x2103, ttl=5), opts_a, session=3), ('127.0.0.1', sd_a_port))
            wait_sd_entry(ctrl_a, 6, 0x2103, True)
            time.sleep(0.1)
            send_udp_rpc(peer_a_udp, ('127.0.0.1', port_a), 0x2101, 1, 3, b'a-resumed')
            wait_udp_rpc_reply(peer_a_udp, app, sess, 11, key_a, 3, b'a-resumed')
            send_udp_rpc(peer_b_udp, ('127.0.0.1', port_b), 0x2102, 1, 3, b'b-after-resume')
            wait_udp_rpc_reply(peer_b_udp, app, sess, 12, key_b, 3, b'b-after-resume')
            print('PASS resuming dom_a re-offers, re-subscribes, and recovers RPC seamlessly')
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read())
            raise
        finally:
            for s in (sd_a_mcast, sd_b_mcast, ctrl_a, peer_a_udp, peer_b_udp, adm, app):
                if s:
                    s.close()
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=8)
            assert proc.returncode == 0
            log.close()


if __name__ == '__main__':
    main()
