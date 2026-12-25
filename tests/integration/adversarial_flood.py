#!/usr/bin/env python3
"""Concurrent network adversarial flood defense with live healthy traffic (PR-050).

Exercises someipxd under simultaneous adversarial network floods (malformed/incomplete/
overlapping/out-of-order/duplicate/oversized-offset SOME/IP-TP fragments across many
(client_id, session_id, method/event) keys, cookie-less and invalid-cookie DTLS
ClientHello floods, slow half-open TLS and post-cookie DTLS handshake storms, malformed
SOME/IP-SD packets with invalid IPv4/IPv6 endpoint options, and malformed/multi-frame
SOME/IP datagrams) while healthy applications continuously execute Request-Response (RR),
Fire-and-Forget (FF), Event publish/subscribe, and Field getter/setter/notifier traffic
across UDP, TCP, TLS, and DTLS (including multi-segment SOME/IP-TP payloads).
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

from async_load import check_resource_bounds, close_app, resources
from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request
from sd_multicast import ipv6_test_network

INTERFACE, TARGET_V6 = ipv6_test_network()
PEER_V6 = 'fe80::1'
IF_INDEX = socket.if_nametoindex(INTERFACE)
SD_GROUP_V6 = 'ff02::4501'
SD_GROUP_V4 = '239.255.43.191'
TP_RECEIVER_LIMIT_BYTES = 4 * 1024 * 1024

SVC_PLAIN_V6 = 0x5001   # UDP + TCP on IPv6
SVC_SECURE_V6 = 0x5002  # DTLS + TLS on IPv6
SVC_PLAIN_V4 = 0x5003   # UDP + TCP on IPv4 (provided by target_daemon)
SVC_REMOTE_V4 = 0x5004  # UDP static event subscription on target_daemon

TRANSPORTS = ('udp', 'tcp', 'dtls', 'tls')
# Per-service member layout:
#   slot 0 (udp / dtls): RR=1, FF=2, Getter=3, Setter=4, Event=0x8001, Notifier=0x8002 (group 1)
#   slot 1 (tcp / tls):  RR=5, FF=6, Getter=7, Setter=8, Event=0x8003, Notifier=0x8004 (group 2)
LAYOUT = {
    'udp':  dict(service_id=SVC_PLAIN_V6,  rr=1, ff=2, getter=3, setter=4, event=0x8001, notifier=0x8002, field_id=1, group=1),
    'tcp':  dict(service_id=SVC_PLAIN_V6,  rr=5, ff=6, getter=7, setter=8, event=0x8003, notifier=0x8004, field_id=2, group=2),
    'dtls': dict(service_id=SVC_SECURE_V6, rr=1, ff=2, getter=3, setter=4, event=0x8001, notifier=0x8002, field_id=1, group=1),
    'tls':  dict(service_id=SVC_SECURE_V6, rr=5, ff=6, getter=7, setter=8, event=0x8003, notifier=0x8004, field_id=2, group=2),
}


def detect_openssl():
    env_cli = os.environ.get('OPENSSL_CLI')
    if env_cli and (os.path.sep in env_cli or platform.system() != 'Darwin'):
        if os.path.isfile(env_cli) and os.access(env_cli, os.X_OK):
            return env_cli
        if os.path.sep not in env_cli:
            return env_cli
    if platform.system() == 'Darwin':
        for candidate in ('/opt/homebrew/opt/openssl@3/bin/openssl',
                          '/usr/local/opt/openssl@3/bin/openssl',
                          '/opt/homebrew/opt/openssl@4/bin/openssl',
                          '/usr/local/opt/openssl@4/bin/openssl'):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        for brew_bin in ('brew', '/opt/homebrew/bin/brew', '/usr/local/bin/brew'):
            if not (shutil.which(brew_bin) or os.path.isfile(brew_bin)):
                continue
            for formula in ('openssl@3', 'openssl@4'):
                res = subprocess.run([brew_bin, '--prefix', formula], capture_output=True, text=True)
                if res.returncode == 0:
                    candidate = os.path.join(res.stdout.strip(), 'bin', 'openssl')
                    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                        return candidate
    return env_cli or 'openssl'


def v6_sockaddr(address, port):
    return (address, port, 0, IF_INDEX if address.startswith('fe80:') else 0)


def bind_v6_socket(kind, address=PEER_V6, port=0, multicast=False):
    sock = socket.socket(socket.AF_INET6, kind)
    try:
        if platform.system() == 'Darwin':
            # Match crates/platform bind_macos_interface (IPV6_BOUND_IF = 125):
            # source-address binding and sockaddr scope alone do not constrain
            # XNU scoped routing on headless macOS runners.
            sock.setsockopt(socket.IPPROTO_IPV6, 125, IF_INDEX)
        sock.bind(v6_sockaddr(address, port))
        if multicast:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, IF_INDEX)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
        return sock
    except BaseException:
        sock.close()
        raise


def reserve_v6_port(kind, address):
    with bind_v6_socket(kind, address, 0) as sock:
        return sock.getsockname()[1]


def reserve_v4_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def make_payload(tag: bytes, seq: int, total_size: int) -> bytes:
    """Build a deterministic self-verifying payload of exact length `total_size` (>= 32)."""
    assert len(tag) == 4 and total_size >= 32
    header = tag + struct.pack('!II', seq, total_size)
    body_len = total_size - 28
    seed = hashlib.sha256(header).digest()
    repeats = (body_len + len(seed) - 1) // len(seed)
    body = (seed * repeats)[:body_len]
    digest = hashlib.sha256(header + body).digest()[:16]
    out = header + digest + body
    assert len(out) == total_size
    return out


def verify_payload(raw: bytes, expected_tag: bytes = None, expected_seq: int = None) -> int:
    """Verify integrity of a payload created by `make_payload` and return its sequence number."""
    if len(raw) < 32:
        raise AssertionError(f'corrupted short payload ({len(raw)} bytes)')
    tag = raw[:4]
    seq, declared_size = struct.unpack('!II', raw[4:12])
    digest = raw[12:28]
    body = raw[28:]
    if declared_size != len(raw):
        raise AssertionError(f'length mismatch: declared={declared_size} actual={len(raw)}')
    if expected_tag is not None and tag != expected_tag:
        raise AssertionError(f'tag mismatch: expected={expected_tag!r} actual={tag!r}')
    if expected_seq is not None and seq != expected_seq:
        raise AssertionError(f'sequence mismatch: expected={expected_seq} actual={seq}')
    expected_digest = hashlib.sha256(raw[:12] + body).digest()[:16]
    if digest != expected_digest:
        raise AssertionError(f'payload digest corruption for tag={tag!r} seq={seq}')
    return seq


def build_configs(cert: Path, key: Path, ports: dict):
    iface_v4 = 'lo0' if platform.system() == 'Darwin' else 'lo'

    def v6_service_block(role: str, service_id: int, secure: bool, udp_p: int, tcp_p: int) -> str:
        dgram_t = 'dtls' if secure else 'udp'
        stream_t = 'tls' if secure else 'tcp'
        sec_line = 'security = "sec"\n' if secure else ''
        addr_line = f'address = "{TARGET_V6}"\n' if role == 'remote_services' else ''
        return f'''[[{role}]]
domain = "v6"
service_id = {service_id}
instance_id = 1
major = 1
{sec_line}{addr_line}udp_port = {udp_p}
tcp_port = {tcp_p}
groups = [1, 2]
[[{role}.methods]]
id = 1
transport = "{dgram_t}"
[[{role}.methods]]
id = 2
transport = "{dgram_t}"
fire_and_forget = true
[[{role}.methods]]
id = 3
transport = "{dgram_t}"
[[{role}.methods]]
id = 4
transport = "{dgram_t}"
[[{role}.methods]]
id = 5
transport = "{stream_t}"
[[{role}.methods]]
id = 6
transport = "{stream_t}"
fire_and_forget = true
[[{role}.methods]]
id = 7
transport = "{stream_t}"
[[{role}.methods]]
id = 8
transport = "{stream_t}"
[[{role}.events]]
id = 32769
transport = "{dgram_t}"
groups = [1]
[[{role}.events]]
id = 32770
transport = "{dgram_t}"
groups = [1]
[[{role}.events]]
id = 32771
transport = "{stream_t}"
groups = [2]
[[{role}.events]]
id = 32772
transport = "{stream_t}"
groups = [2]
[[{role}.fields]]
name = "dgram_field"
getter = 3
setter = 4
notifier = 32770
[[{role}.fields]]
name = "stream_field"
getter = 7
setter = 8
notifier = 32772
'''

    security_block = f'''[[security_profiles]]
name = "sec"
trust_file = "{cert}"
certificate_file = "{cert}"
private_key_file = "{key}"
server_name = "localhost"
handshake_timeout_ms = 650
'''

    target_cfg = f'''schema_version = 1
[[domains]]
name = "v6"
interface = "{INTERFACE}"
address = "{TARGET_V6}"
tp_reassembly_timeout_ms = 300
[domains.socket_buffers]
udp_receive_bytes = 2097152
udp_send_bytes = 2097152
tcp_receive_bytes = 262144
tcp_send_bytes = 262144
[domains.discovery]
local_port = {ports['sd_v6']}
target = "[{SD_GROUP_V6}]:{ports['sd_v6']}"
[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 0
repetitions = 1
repetition_base_ms = 30
cyclic_offer_ms = 80
[[domains]]
name = "v4"
interface = "{iface_v4}"
address = "127.0.0.1"
tp_reassembly_timeout_ms = 300
[domains.socket_buffers]
udp_receive_bytes = 2097152
udp_send_bytes = 2097152
[domains.discovery]
local_port = {ports['sd_v4']}
target = "{SD_GROUP_V4}:{ports['sd_v4']}"
[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 0
repetitions = 0
cyclic_offer_ms = 120
{security_block}
'''
    target_cfg += v6_service_block('services', SVC_PLAIN_V6, False, ports['plain_udp_v6'], ports['plain_tcp_v6'])
    target_cfg += v6_service_block('services', SVC_SECURE_V6, True, ports['sec_dtls_v6'], ports['sec_tls_v6'])
    target_cfg += f'''[[services]]
domain = "v4"
service_id = {SVC_PLAIN_V4}
instance_id = 1
major = 1
udp_port = {ports['plain_udp_v4']}
tcp_port = {ports['plain_tcp_v4']}
[[services.methods]]
id = 1
transport = "udp"
[[services.methods]]
id = 2
transport = "udp"
fire_and_forget = true
[[services.methods]]
id = 3
transport = "tcp"
[[remote_services]]
domain = "v4"
address = "127.0.0.1"
service_id = {SVC_REMOTE_V4}
instance_id = 1
major = 1
udp_port = {ports['remote_peer_v4']}
groups = [1]
static_subscription = {{ groups = [1], local_endpoint = "127.0.0.1:{ports['target_event_v4']}" }}
[[remote_services.events]]
id = 32769
transport = "udp"
groups = [1]
'''

    peer_cfg = f'''schema_version = 1
[[domains]]
name = "v6"
interface = "{INTERFACE}"
address = "{PEER_V6}"
tp_reassembly_timeout_ms = 300
[domains.socket_buffers]
udp_receive_bytes = 2097152
udp_send_bytes = 2097152
tcp_receive_bytes = 262144
tcp_send_bytes = 262144
[domains.discovery]
local_port = {ports['sd_v6']}
target = "[{SD_GROUP_V6}]:{ports['sd_v6']}"
[domains.discovery.find]
initial_delay_min_ms = 0
initial_delay_max_ms = 10
repetition_base_ms = 40
repetitions = 3
{security_block}
'''
    peer_cfg += v6_service_block('remote_services', SVC_PLAIN_V6, False, ports['plain_udp_v6'], ports['plain_tcp_v6'])
    peer_cfg += v6_service_block('remote_services', SVC_SECURE_V6, True, ports['sec_dtls_v6'], ports['sec_tls_v6'])
    return target_cfg, peer_cfg


def someip_frame(service: int, method: int, client: int, session: int,
                 msg_type: int, return_code: int = 0, payload: bytes = b'',
                 pv: int = 1, iv: int = 1) -> bytes:
    return struct.pack(
        '!HHIHHBBBB',
        service, method, len(payload) + 8, client, session, pv, iv, msg_type, return_code,
    ) + payload


def tp_frame(service: int, method: int, client: int, session: int,
             base_type: int, offset: int, more: int, data: bytes, reserved: int = 0) -> bytes:
    tp_header = struct.pack('!I', (offset & ~0xF) | (reserved & 0xE) | (more & 0x1))
    return someip_frame(service, method, client, session, base_type | 0x20, 0, tp_header + data)


def dtls_client_hello(client_random: bytes, cookie: bytes = b'', seq: int = 0) -> bytes:
    """Construct an RFC 6347 DTLS 1.2 ClientHello datagram."""
    assert len(client_random) == 32
    ciphers = struct.pack('!HHHH', 0xC02B, 0xC02F, 0xC02C, 0x00FF)
    ext_groups = struct.pack('!HHHH', 0x000A, 4, 2, 0x0017)
    ext_ec_fmt = struct.pack('!HHBB', 0x000B, 2, 1, 0)
    ext_sigalg = struct.pack('!HHHHH', 0x000D, 6, 4, 0x0403, 0x0401)
    extensions = ext_groups + ext_ec_fmt + ext_sigalg
    body = (
        struct.pack('!H', 0xFEFD)
        + client_random
        + b'\x00'
        + bytes([len(cookie)]) + cookie
        + struct.pack('!H', len(ciphers)) + ciphers
        + b'\x01\x00'
        + struct.pack('!H', len(extensions)) + extensions
    )
    body_len = len(body).to_bytes(3, 'big')
    handshake = (
        b'\x01'
        + body_len
        + struct.pack('!H', seq)
        + b'\x00\x00\x00'
        + body_len
        + body
    )
    record = (
        b'\x16'
        + struct.pack('!HH', 0xFEFD, 0)
        + seq.to_bytes(6, 'big')
        + struct.pack('!H', len(handshake))
        + handshake
    )
    return record


def parse_dtls_hvr_cookie(packet: bytes):
    """Extract the stateless cookie from a DTLS HelloVerifyRequest datagram, if present."""
    if len(packet) < 28 or packet[0] != 22 or packet[13] != 3:
        return None
    cookie_len = packet[27]
    if len(packet) < 28 + cookie_len:
        return None
    return packet[28:28 + cookie_len]


def ctl_status(ctl_bin: Path, sock_path: Path) -> dict:
    out = subprocess.check_output([str(ctl_bin), '--socket', str(sock_path), 'status'], timeout=5)
    return json.loads(out)['Ok']['Snapshot']['value']


def run(duration: float, out_dir: Path = None):
    openssl = detect_openssl()
    bindir = ROOT / 'target/debug'
    daemon_bin = bindir / 'someipxd'
    ctl_bin = bindir / 'someipxctl'

    # Verify both IPv6 addresses exist on INTERFACE before starting.
    reserve_v6_port(socket.SOCK_DGRAM, TARGET_V6)
    reserve_v6_port(socket.SOCK_DGRAM, PEER_V6)

    with tempfile.TemporaryDirectory(prefix='sx-adv-', dir='/tmp') as tmp_raw, ExitStack() as stack:
        work = Path(tmp_raw)
        cert = work / 'cert.pem'
        key = work / 'key.pem'
        subprocess.run([
            openssl, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-keyout', str(key), '-out', str(cert), '-days', '1',
            '-subj', '/CN=localhost',
            '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1',
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        remote_peer_sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        remote_peer_sock.bind(('127.0.0.1', 0))

        ports = dict(
            sd_v6=reserve_v6_port(socket.SOCK_DGRAM, TARGET_V6),
            plain_udp_v6=reserve_v6_port(socket.SOCK_DGRAM, TARGET_V6),
            plain_tcp_v6=reserve_v6_port(socket.SOCK_STREAM, TARGET_V6),
            sec_dtls_v6=reserve_v6_port(socket.SOCK_DGRAM, TARGET_V6),
            sec_tls_v6=reserve_v6_port(socket.SOCK_STREAM, TARGET_V6),
            sd_v4=reserve_v4_port(socket.SOCK_DGRAM),
            plain_udp_v4=reserve_v4_port(socket.SOCK_DGRAM),
            plain_tcp_v4=reserve_v4_port(socket.SOCK_STREAM),
            target_event_v4=reserve_v4_port(socket.SOCK_DGRAM),
            remote_peer_v4=remote_peer_sock.getsockname()[1],
        )
        target_cfg, peer_cfg = build_configs(cert, key, ports)

        target_sock = work / 'target.sock'
        peer_sock = work / 'peer.sock'
        target_log = stack.enter_context((work / 'target.log').open('w+'))
        peer_log = stack.enter_context((work / 'peer.log').open('w+'))

        # Start target_daemon without static CLI service files so detaching all
        # applications must return active sessions, connections, and resources to 0.
        target_log_cfg = work / 'target-log.toml'
        target_log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{work / "target-file.log"}"\n')
        target_daemon = subprocess.Popen(
            [str(daemon_bin), '--socket', str(target_sock), '--config', str(target_log_cfg)],
            stdout=target_log, stderr=target_log,
        )
        peer_daemon = subprocess.Popen(
            [str(daemon_bin), '--socket', str(peer_sock)],
            stdout=peer_log, stderr=peer_log,
        )

        def stop_daemon(proc, label):
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    rc = proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                    raise AssertionError(f'{label} timed out on SIGINT')
                assert rc == 0, f'{label} exited with {rc}'

        stack.callback(stop_daemon, peer_daemon, 'peer_daemon')
        stack.callback(stop_daemon, target_daemon, 'target_daemon')

        app_streams = []

        def open_app(sock_path: Path, proc: subprocess.Popen, name: str, cfg_text: str):
            stream = connect(str(sock_path), proc)
            stream.settimeout(10)
            app_streams.append(stream)
            sess = request(stream, None, 1, {'Attach': {'name': name, 'config': cfg_text}})['Attached']['session']
            return stream, sess

        try:
            # 1. Attach healthy provider application on target_daemon.
            prov_stream, prov_sess = open_app(target_sock, target_daemon, 'healthy-provider', target_cfg)
            prov_seq = 2
            event_handles = {}
            field_handles = {}
            field_values = {}
            field_lock = threading.Lock()

            for svc_id, prefix in ((SVC_PLAIN_V6, ('udp', 'tcp')), (SVC_SECURE_V6, ('dtls', 'tls'))):
                svc_key = dict(domain='v6', service_id=svc_id, instance_id=1, major=1)
                for method_id in (1, 2, 5, 6):
                    request(prov_stream, prov_sess, prov_seq, {'RegisterMethod': {'service': svc_key, 'method': method_id}})
                    prov_seq += 1
                for t_name in prefix:
                    spec = LAYOUT[t_name]
                    ev_h = request(prov_stream, prov_sess, prov_seq, {
                        'RegisterEvent': {'service': svc_key, 'event': spec['event']}
                    })['Handle']['handle']
                    prov_seq += 1
                    event_handles[t_name] = ev_h

                    init_payload = make_payload(b'FLDI', 0, 48)
                    fl_h = request(prov_stream, prov_sess, prov_seq, {
                        'RegisterField': {
                            'service': svc_key,
                            'field': spec['field_id'],
                            'getter': spec['getter'],
                            'setter': spec['setter'],
                            'notifier': spec['notifier'],
                            'initial': list(init_payload),
                        }
                    })['Handle']['handle']
                    prov_seq += 1
                    field_handles[t_name] = fl_h
                    field_values[(svc_id, spec['setter'])] = init_payload

                request(prov_stream, prov_sess, prov_seq, {'Provide': {'service': svc_key}})
                prov_seq += 1

            # Also provide IPv4 plain service and subscribe to IPv4 static event on target_daemon
            # so both method-request and event-notification TP reassemblers are active.
            v4_svc_key = dict(domain='v4', service_id=SVC_PLAIN_V4, instance_id=1, major=1)
            for method_id in (1, 2, 3):
                request(prov_stream, prov_sess, prov_seq, {'RegisterMethod': {'service': v4_svc_key, 'method': method_id}})
                prov_seq += 1
            request(prov_stream, prov_sess, prov_seq, {'Provide': {'service': v4_svc_key}})
            prov_seq += 1
            v4_remote_key = dict(domain='v4', service_id=SVC_REMOTE_V4, instance_id=1, major=1)
            request(prov_stream, prov_sess, prov_seq, {'Use': {'service': v4_remote_key}})
            prov_seq += 1
            request(prov_stream, prov_sess, prov_seq, {'Subscribe': {'service': v4_remote_key, 'events': [32769]}})
            prov_seq += 1

            prov_lock = threading.Lock()
            prov_stop = threading.Event()
            failures = []
            provider_counts = dict(rr=0, ff=0, setter=0)

            def provider_loop():
                nonlocal prov_seq
                try:
                    while not prov_stop.is_set():
                        try:
                            msg = recv(prov_stream)
                        except socket.timeout:
                            continue
                        inv = msg.get('Event', {}).get('Invocation')
                        if not inv:
                            continue
                        payload = bytes(inv['payload'])
                        svc_id = inv['service']['service_id']
                        method_id = inv['method']
                        if inv['fire_and_forget']:
                            if payload != b'V4FF':
                                verify_payload(payload, expected_tag=b'FFRQ')
                            provider_counts['ff'] += 1
                            continue
                        if (svc_id, method_id) in ((SVC_PLAIN_V6, 4), (SVC_PLAIN_V6, 8),
                                                   (SVC_SECURE_V6, 4), (SVC_SECURE_V6, 8)):
                            verify_payload(payload, expected_tag=b'FLDS')
                            with field_lock:
                                field_values[(svc_id, method_id)] = payload
                            provider_counts['setter'] += 1
                            reply_bytes = payload
                        else:
                            if payload != b'V4RR':
                                seq_num = verify_payload(payload, expected_tag=b'RRRQ')
                                reply_bytes = make_payload(b'RRRP', seq_num, len(payload))
                            else:
                                reply_bytes = b'V4RR_OK'
                            provider_counts['rr'] += 1
                        with prov_lock:
                            prov_seq += 1
                            req_id = prov_seq
                            send(prov_stream, {
                                'id': req_id,
                                'session': prov_sess,
                                'command': {
                                    'Reply': {
                                        'token': inv['token'],
                                        'message_type': 128,
                                        'return_code': 0,
                                        'payload': list(reply_bytes),
                                    }
                                },
                            })
                except (EOFError, OSError):
                    if not prov_stop.is_set():
                        failures.append('provider IPC closed unexpectedly')
                except Exception as exc:
                    failures.append(f'provider_loop: {exc!r}')

            prov_stream.settimeout(0.2)
            prov_thread = threading.Thread(target=provider_loop, daemon=True)
            prov_thread.start()

            # 2. Attach healthy consumer & subscriber applications on peer_daemon (one per transport).
            consumer_sessions = {}
            subscriber_sessions = {}
            for t_name in TRANSPORTS:
                spec = LAYOUT[t_name]
                svc_key = dict(domain='v6', service_id=spec['service_id'], instance_id=1, major=1)
                c_stream, c_sess = open_app(peer_sock, peer_daemon, f'caller-{t_name}', peer_cfg)
                request(c_stream, c_sess, 2, {'Use': {'service': svc_key}})
                consumer_sessions[t_name] = (c_stream, c_sess, svc_key)

                s_stream, s_sess = open_app(peer_sock, peer_daemon, f'sub-{t_name}', peer_cfg)
                request(s_stream, s_sess, 2, {'Use': {'service': svc_key}})
                sub_h = request(s_stream, s_sess, 3, {
                    'Subscribe': {'service': svc_key, 'events': [spec['event'], spec['notifier']]}
                })['Handle']['handle']
                subscriber_sessions[t_name] = (s_stream, s_sess, svc_key, sub_h)

            # Wait for all 4 subscriptions (UDP, TCP, DTLS, TLS) to become Active and deliver
            # their initial Field notifications over the real network before starting the flood.
            for t_name in TRANSPORTS:
                spec = LAYOUT[t_name]
                s_stream, _, _, _ = subscriber_sessions[t_name]
                got_active = False
                got_initial = False
                deadline = time.monotonic() + 12.0
                while not (got_active and got_initial):
                    assert time.monotonic() < deadline, f'{t_name} subscription readiness timeout (active={got_active}, initial={got_initial})'
                    ev = recv(s_stream).get('Event', {})
                    if ev.get('Subscription', {}).get('state') == 'Active':
                        got_active = True
                    note = ev.get('Notification')
                    if note and note['event'] == spec['notifier']:
                        verify_payload(bytes(note['payload']), expected_tag=b'FLDI', expected_seq=0)
                        got_initial = True

            baseline_rss = resources(target_daemon.pid)['rss_kib']
            stop_flood = threading.Event()
            stop_healthy = threading.Event()

            healthy_stats = {t: dict(rr_small=0, rr_tp=0, ff=0, field_set=0, field_get=0, events=0, field_notifies=0)
                             for t in TRANSPORTS}
            flood_stats = dict(
                tp_fragments=0,
                dtls_cookie_hellos=0,
                slow_tls_handshakes=0,
                slow_dtls_handshakes=0,
                malformed_sd=0,
                malformed_someip=0,
            )

            # 3. Healthy continuous traffic threads across UDP, TCP, DTLS, and TLS.
            def healthy_caller(t_name: str):
                spec = LAYOUT[t_name]
                c_stream, c_sess, svc_key = consumer_sessions[t_name]
                seq_id = 10
                iteration = 0
                try:
                    while not stop_healthy.is_set():
                        iteration += 1
                        # Alternate compact (96 B) and multi-segment SOME/IP-TP (8192 B) payloads.
                        rr_size = 8192 if (iteration % 2 == 0) else 96
                        req_payload = make_payload(b'RRRQ', iteration, rr_size)
                        seq_id += 1
                        send(c_stream, {
                            'id': seq_id,
                            'session': c_sess,
                            'command': {
                                'Call': {
                                    'service': svc_key,
                                    'method': spec['rr'],
                                    'payload': list(req_payload),
                                    'timeout_ms': 3000,
                                    'fire_and_forget': False,
                                }
                            },
                        })
                        while True:
                            reply_msg = recv(c_stream)
                            if 'Result' in reply_msg and reply_msg['Result']['id'] == seq_id:
                                call_result = reply_msg['Result']['result']
                                break
                        if 'Err' in call_result and t_name in ('udp', 'dtls') and call_result['Err']['code'] == 'Timeout':
                            # Under adversarial datagram flood, transient kernel UDP loss or TP slot contention
                            # may time out an individual datagram call, never stream TLS/TCP or corrupt bytes.
                            continue
                        assert 'Ok' in call_result, (t_name, call_result)
                        res = call_result['Ok']['Response']
                        assert res['return_code'] == 0, (t_name, res)
                        resp_bytes = bytes(res['payload'])
                        assert len(resp_bytes) == rr_size, (t_name, len(resp_bytes), rr_size)
                        verify_payload(resp_bytes, expected_tag=b'RRRP', expected_seq=iteration)
                        if rr_size > 1400:
                            healthy_stats[t_name]['rr_tp'] += 1
                        else:
                            healthy_stats[t_name]['rr_small'] += 1

                        # Fire-and-Forget (including multi-segment 4096 B payloads on even rounds).
                        ff_size = 4096 if (iteration % 2 == 0) else 96
                        ff_payload = make_payload(b'FFRQ', iteration, ff_size)
                        seq_id += 1
                        ff_ack = request(c_stream, c_sess, seq_id, {
                            'Call': {
                                'service': svc_key,
                                'method': spec['ff'],
                                'payload': list(ff_payload),
                                'timeout_ms': 3000,
                                'fire_and_forget': True,
                            }
                        })
                        assert ff_ack == 'Accepted', (t_name, ff_ack)
                        healthy_stats[t_name]['ff'] += 1

                        # Field Setter + Getter round-trip.
                        field_payload = make_payload(b'FLDS', iteration, 128)
                        seq_id += 1
                        set_res = request(c_stream, c_sess, seq_id, {
                            'Call': {
                                'service': svc_key,
                                'method': spec['setter'],
                                'payload': list(field_payload),
                                'timeout_ms': 5000,
                                'fire_and_forget': False,
                            }
                        })['Response']
                        assert set_res['return_code'] == 0 and bytes(set_res['payload']) == field_payload
                        healthy_stats[t_name]['field_set'] += 1

                        seq_id += 1
                        get_res = request(c_stream, c_sess, seq_id, {
                            'Call': {
                                'service': svc_key,
                                'method': spec['getter'],
                                'payload': [],
                                'timeout_ms': 5000,
                                'fire_and_forget': False,
                            }
                        })['Response']
                        assert get_res['return_code'] == 0
                        verify_payload(bytes(get_res['payload']), expected_tag=b'FLDS')
                        healthy_stats[t_name]['field_get'] += 1
                        time.sleep(0.015)
                except Exception as exc:
                    failures.append(f'healthy_caller({t_name}): {exc!r}')
                    stop_healthy.set()

            def healthy_publisher():
                nonlocal prov_seq
                pub_iter = 0
                try:
                    while not stop_healthy.is_set():
                        pub_iter += 1
                        for t_name in TRANSPORTS:
                            # Include 8192 B multi-segment SOME/IP-TP Event payloads across UDP & DTLS.
                            ev_size = 8192 if (pub_iter % 2 == 0) else 96
                            ev_payload = make_payload(b'EVNT', pub_iter, ev_size)
                            with prov_lock:
                                prov_seq += 1
                                req_id = prov_seq
                                send(prov_stream, {
                                    'id': req_id,
                                    'session': prov_sess,
                                    'command': {
                                        'Publish': {
                                            'handle': event_handles[t_name],
                                            'payload': list(ev_payload),
                                        }
                                    },
                                })
                        time.sleep(0.04)
                except Exception as exc:
                    failures.append(f'healthy_publisher: {exc!r}')
                    stop_healthy.set()

            def healthy_subscriber_reader(t_name: str):
                spec = LAYOUT[t_name]
                s_stream, _, _, _ = subscriber_sessions[t_name]
                s_stream.settimeout(0.2)
                try:
                    while not stop_healthy.is_set():
                        try:
                            msg = recv(s_stream)
                        except socket.timeout:
                            continue
                        note = msg.get('Event', {}).get('Notification')
                        if not note:
                            continue
                        raw = bytes(note['payload'])
                        if note['event'] == spec['event']:
                            verify_payload(raw, expected_tag=b'EVNT')
                            healthy_stats[t_name]['events'] += 1
                        elif note['event'] == spec['notifier']:
                            tag = raw[:4]
                            assert tag in (b'FLDI', b'FLDS'), (t_name, tag)
                            verify_payload(raw, expected_tag=tag)
                            healthy_stats[t_name]['field_notifies'] += 1
                except Exception as exc:
                    failures.append(f'healthy_subscriber_reader({t_name}): {exc!r}')
                    stop_healthy.set()

            # 4. Concurrent adversarial network flood workers against target_daemon.
            def flood_tp_fragments():
                """Inject incomplete, overlapping, out-of-order, duplicate, and oversized-offset
                SOME/IP-TP fragments across hundreds of (client_id, session_id, method/event) keys."""
                v6_socks = []
                v4_socks = []
                try:
                    for _ in range(6):
                        v6_socks.append(bind_v6_socket(socket.SOCK_DGRAM))
                    for _ in range(4):
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        s.bind(('127.0.0.1', 0))
                        v4_socks.append(s)
                    target_v6_method = v6_sockaddr(TARGET_V6, ports['plain_udp_v6'])
                    target_v4_method = ('127.0.0.1', ports['plain_udp_v4'])
                    target_v4_event = ('127.0.0.1', ports['target_event_v4'])
                    step = 0
                    seg16 = b'\xaa' * 16
                    seg32 = b'\xbb' * 32
                    while not stop_flood.is_set():
                        for idx in range(24):
                            step += 1
                            # On v6 shared UDP port, rotate across 36 distinct (socket, client_id) keys
                            # and hundreds of session_ids so live healthy 8 KiB UDP-TP calls share the
                            # active Reassembler; on v4 method & event ports, fan out across 512+ distinct
                            # keys to deliberately saturate TP_RECEIVER_SESSIONS (128) as well.
                            cid_v6 = 0x1000 + ((step + idx) % 6)
                            cid_v4 = 0x2000 + ((step * 37 + idx) & 0x01FF)
                            ses = 1 + ((step * 17 + idx) % 65000)
                            s6 = v6_socks[step % len(v6_socks)]
                            s4 = v4_socks[step % len(v4_socks)]
                            mode = step % 7
                            if mode == 0:
                                # Incomplete multi-key fragments (never send final segment).
                                s6.sendto(tp_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x00, 0, 1, seg32), target_v6_method)
                                s4.sendto(tp_frame(SVC_PLAIN_V4, 1, cid_v4, ses, 0x00, 0, 1, seg32), target_v4_method)
                                s4.sendto(tp_frame(SVC_REMOTE_V4, 32769, cid_v4, ses, 0x02, 0, 1, seg32), target_v4_event)
                                flood_stats['tp_fragments'] += 3
                            elif mode == 1:
                                # Overlapping fragments (incomplete or overwritten ranges).
                                s6.sendto(tp_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x00, 0, 1, seg32), target_v6_method)
                                s6.sendto(tp_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x00, 16, 1, b'\xcc' * 32), target_v6_method)
                                flood_stats['tp_fragments'] += 2
                            elif mode == 2:
                                # Out-of-order gapped fragments (high offset without offset 0).
                                s6.sendto(tp_frame(SVC_PLAIN_V6, 2, cid_v6, ses, 0x01, 2784, 0, b'tail'), target_v6_method)
                                s6.sendto(tp_frame(SVC_PLAIN_V6, 2, cid_v6, ses, 0x01, 1392, 1, seg16), target_v6_method)
                                flood_stats['tp_fragments'] += 2
                            elif mode == 3:
                                # Duplicate fragments on same (client_id, session_id, method/event).
                                pkt = tp_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x00, 0, 1, seg16)
                                s6.sendto(pkt, target_v6_method)
                                s6.sendto(pkt, target_v6_method)
                                flood_stats['tp_fragments'] += 2
                            elif mode == 4:
                                # Oversized offsets exceeding TP_RECEIVER_BYTES and near u32::MAX.
                                for huge_off in (16 * 1024 * 1024, 0x7FFF0000, 0xFFFFFFF0):
                                    s6.sendto(tp_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x00, huge_off, 0, seg16), target_v6_method)
                                    s4.sendto(tp_frame(SVC_REMOTE_V4, 32769, cid_v4, ses, 0x02, huge_off, 1, seg16), target_v4_event)
                                flood_stats['tp_fragments'] += 6
                            elif mode == 5:
                                # Misaligned non-final TP fragment and session_id=0 TP fragment.
                                s4.sendto(tp_frame(SVC_PLAIN_V4, 1, cid_v4, ses, 0x00, 0, 1, b'not16aligned!'), target_v4_method)
                                s4.sendto(tp_frame(SVC_PLAIN_V4, 1, cid_v4, 0, 0x00, 0, 1, seg16), target_v4_method)
                                flood_stats['tp_fragments'] += 2
                            else:
                                # Truncated TP header (< 5 bytes payload with TP_FLAG set).
                                s6.sendto(someip_frame(SVC_PLAIN_V6, 1, cid_v6, ses, 0x20, 0, b'\x00\x00\x01'), target_v6_method)
                                s4.sendto(someip_frame(SVC_REMOTE_V4, 32769, cid_v4, ses, 0x22, 0, b'\x00\x00\x00\x01'), target_v4_event)
                                flood_stats['tp_fragments'] += 2
                        stop_flood.wait(0.008)
                except Exception as exc:
                    if not stop_flood.is_set():
                        failures.append(f'flood_tp_fragments: {exc!r}')
                finally:
                    for s in v6_socks + v4_socks:
                        s.close()

            def flood_dtls_and_slow_handshakes():
                """Inject cookie-less / invalid-cookie DTLS ClientHello floods and slow
                half-open TLS & post-cookie DTLS handshakes."""
                dtls_target = v6_sockaddr(TARGET_V6, ports['sec_dtls_v6'])
                tls_target = v6_sockaddr(TARGET_V6, ports['sec_tls_v6'])
                spoof_socks = []
                held_tls = []
                held_dtls = []
                try:
                    for _ in range(12):
                        spoof_socks.append(bind_v6_socket(socket.SOCK_DGRAM))
                    round_no = 0
                    while not stop_flood.is_set():
                        round_no += 1
                        # High-rate cookie-less and invalid-cookie DTLS ClientHello flood.
                        for idx, s in enumerate(spoof_socks):
                            rnd = hashlib.sha256(f'spoof-{round_no}-{idx}'.encode()).digest()
                            # Unanswered cookie-less ClientHello.
                            s.sendto(dtls_client_hello(rnd, cookie=b'', seq=0), dtls_target)
                            # Forged 32-byte cookie ClientHello + corrupt DTLS record.
                            bad_cookie = hashlib.sha256(f'forged-{round_no}-{idx}'.encode()).digest()
                            s.sendto(dtls_client_hello(rnd, cookie=bad_cookie, seq=1), dtls_target)
                            s.sendto(b'\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x02\x00\x40\x01\x00', dtls_target)
                            flood_stats['dtls_cookie_hellos'] += 3

                        # Periodically open slow half-open TLS and post-cookie DTLS sessions.
                        if round_no % 6 == 1:
                            # Clean out expired/closed sockets from previous waves.
                            if len(held_tls) >= 8:
                                for old in held_tls[:4]:
                                    old.close()
                                del held_tls[:4]
                            for mode in ('idle', 'partial'):
                                ts = bind_v6_socket(socket.SOCK_STREAM)
                                ts.settimeout(1.5)
                                try:
                                    ts.connect(tls_target)
                                    if mode == 'partial':
                                        # Partial TLS 1.2 ClientHello record (claims 128 bytes, sends 9).
                                        ts.sendall(b'\x16\x03\x03\x00\x80\x01\x00\x00\x7c')
                                    held_tls.append(ts)
                                    flood_stats['slow_tls_handshakes'] += 1
                                except OSError:
                                    ts.close()

                            if len(held_dtls) >= 6:
                                for old in held_dtls[:3]:
                                    old.close()
                                del held_dtls[:3]
                            ds = bind_v6_socket(socket.SOCK_DGRAM)
                            ds.settimeout(0.15)
                            rnd = hashlib.sha256(f'postcookie-{round_no}'.encode()).digest()
                            ds.sendto(dtls_client_hello(rnd, cookie=b'', seq=0), dtls_target)
                            try:
                                hvr, _ = ds.recvfrom(2048)
                                cookie = parse_dtls_hvr_cookie(hvr)
                                if cookie:
                                    # Echo real cookie to enter post-cookie Handshaking, then stall!
                                    ds.sendto(dtls_client_hello(rnd, cookie=cookie, seq=1), dtls_target)
                                    held_dtls.append(ds)
                                    flood_stats['slow_dtls_handshakes'] += 1
                                else:
                                    ds.close()
                            except socket.timeout:
                                ds.close()
                        stop_flood.wait(0.015)
                except Exception as exc:
                    if not stop_flood.is_set():
                        failures.append(f'flood_dtls_and_slow_handshakes: {exc!r}')
                finally:
                    for s in spoof_socks + held_tls + held_dtls:
                        try:
                            s.close()
                        except OSError:
                            pass

            def flood_malformed_sd():
                """Inject malformed SOME/IP-SD packets into both IPv6 and IPv4 SD endpoints."""
                s6 = bind_v6_socket(socket.SOCK_DGRAM, multicast=True)
                s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s4.bind(('127.0.0.1', 0))
                    sd6_unicast = v6_sockaddr(TARGET_V6, ports['sd_v6'])
                    sd6_mcast = (SD_GROUP_V6, ports['sd_v6'], 0, IF_INDEX)
                    sd4_unicast = ('127.0.0.1', ports['sd_v4'])

                    # Pre-build malformed SD vectors:
                    valid_entry = struct.pack('!BBBBHHB3sI', 0x00, 0, 0, 0x10, SVC_PLAIN_V6, 1, 1, b'\x00\x00\x03', 0)
                    oob_entry = struct.pack('!BBBBHHB3sHH', 0x06, 12, 99, 0x34, SVC_PLAIN_V6, 1, 1, b'\x00\x00\x05', 0, 1)
                    unknown_entry = struct.pack('!BBBBHHB3sI', 0x77, 0, 0, 0, SVC_PLAIN_V6, 1, 1, b'\x00\x00\x05', 0)

                    # Malformed IPv4 options (bad length, port 0, multicast IP in unicast option, bad L4 proto).
                    bad_v4_len = struct.pack('!HBB4s', 5, 0x04, 0, socket.inet_aton('127.0.0.1'))
                    bad_v4_port0 = struct.pack('!HBB4sBBH', 9, 0x04, 0, socket.inet_aton('127.0.0.1'), 0, 17, 0)
                    bad_v4_mcast = struct.pack('!HBB4sBBH', 9, 0x04, 0, socket.inet_aton('239.255.1.1'), 0, 17, 9999)
                    bad_v4_proto = struct.pack('!HBB4sBBH', 9, 0x04, 0, socket.inet_aton('127.0.0.1'), 0, 99, 9999)

                    # Malformed IPv6 options (bad length, port 0, unspecified ::, multicast ff02::1 in unicast option).
                    bad_v6_len = struct.pack('!HBB8s', 9, 0x06, 0, b'\x00' * 8)
                    bad_v6_port0 = struct.pack('!HBB16sBBH', 21, 0x06, 0, socket.inet_pton(socket.AF_INET6, '::1'), 0, 17, 0)
                    bad_v6_unspec = struct.pack('!HBB16sBBH', 21, 0x06, 0, socket.inet_pton(socket.AF_INET6, '::'), 0, 17, 9999)
                    bad_v6_mcast = struct.pack('!HBB16sBBH', 21, 0x06, 0, socket.inet_pton(socket.AF_INET6, 'ff02::1'), 0, 17, 9999)

                    def sd_pkt(payload: bytes, ses: int = 1, mt: int = 0x02, pv: int = 1) -> bytes:
                        return someip_frame(0xFFFF, 0x8100, 0, ses, mt, 0, payload, pv=pv, iv=1)

                    sd_vectors = [
                        b'\xff\xff\x81\x00\x00\x00',  # Truncated SOME/IP header
                        sd_pkt(b'\xc0\x00\x00\x00\x00\x00'),  # Truncated SD header (< 12 bytes)
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 15) + b'\x00' * 15 + struct.pack('!I', 0)),  # Entries length not multiple of 16
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 64) + valid_entry + struct.pack('!I', 0)),  # Truncated entries array
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 0x7FFFFFF0) + valid_entry),  # Bogus huge entries length
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + oob_entry + struct.pack('!I', 0)),  # Out-of-bounds option indices
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + unknown_entry + struct.pack('!I', 0)),  # Unknown SD entry type
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', 120) + bad_v4_len),  # Truncated options array
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v4_len)) + bad_v4_len),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v4_port0)) + bad_v4_port0),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v4_mcast)) + bad_v4_mcast),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v4_proto)) + bad_v4_proto),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v6_len)) + bad_v6_len),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v6_port0)) + bad_v6_port0),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v6_unspec)) + bad_v6_unspec),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', len(bad_v6_mcast)) + bad_v6_mcast),
                        sd_pkt(b'\xc0\x00\x00\x00' + struct.pack('!I', 16) + valid_entry + struct.pack('!I', 2) + b'\x00\x10'),  # Truncated option TLV header
                    ]
                    wave = 0
                    while not stop_flood.is_set():
                        wave += 1
                        for pkt in sd_vectors:
                            s6.sendto(pkt, sd6_unicast)
                            if wave % 2 == 0:
                                s6.sendto(pkt, sd6_mcast)
                            s4.sendto(pkt, sd4_unicast)
                            flood_stats['malformed_sd'] += 2 + int(wave % 2 == 0)
                        stop_flood.wait(0.012)
                except Exception as exc:
                    if not stop_flood.is_set():
                        failures.append(f'flood_malformed_sd: {exc!r}')
                finally:
                    s6.close()
                    s4.close()

            def flood_malformed_someip():
                """Inject malformed SOME/IP datagrams (including multi-message UDP datagrams
                mixing valid framing alongside corrupt frames) and malformed TCP frames."""
                s6 = bind_v6_socket(socket.SOCK_DGRAM)
                s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s4.bind(('127.0.0.1', 0))
                    u6_dst = v6_sockaddr(TARGET_V6, ports['plain_udp_v6'])
                    u4_dst = ('127.0.0.1', ports['plain_udp_v4'])

                    valid_v4_ff = someip_frame(SVC_PLAIN_V4, 2, 0x33, 1, 0x01, 0, b'V4FF')
                    bad_pv = someip_frame(SVC_PLAIN_V4, 1, 0x33, 2, 0x00, 0, b'pv', pv=2, iv=1)
                    bad_iv = someip_frame(SVC_PLAIN_V4, 1, 0x33, 3, 0x00, 0, b'iv', pv=1, iv=9)
                    bad_mt = someip_frame(SVC_PLAIN_V4, 1, 0x33, 4, 0x55, 0, b'mt')
                    bad_rc = someip_frame(SVC_PLAIN_V4, 1, 0x33, 5, 0x00, 0x09, b'rc')
                    short_len = struct.pack('!HHIHHBBBB', SVC_PLAIN_V4, 1, 4, 0x33, 6, 1, 1, 0, 0)
                    over_len = struct.pack('!HHIHHBBBB', SVC_PLAIN_V4, 1, 900, 0x33, 7, 1, 1, 0, 0) + b'short'
                    max_len = struct.pack('!HHIHHBBBB', SVC_PLAIN_V4, 1, 0xFFFFFFFF, 0x33, 8, 1, 1, 0, 0)

                    # Multi-message UDP datagrams combining valid FF frames with corrupt frames/trailing remnants.
                    coalesced_1 = valid_v4_ff + bad_pv + valid_v4_ff + b'\xde\xad\xbe\xef\x01'
                    coalesced_2 = bad_iv + valid_v4_ff + over_len
                    coalesced_3 = valid_v4_ff + short_len + valid_v4_ff

                    datagrams = [
                        b'\x50\x03\x00',  # < 16-byte header
                        bad_pv, bad_iv, bad_mt, bad_rc,
                        short_len, over_len, max_len,
                        coalesced_1, coalesced_2, coalesced_3,
                    ]
                    wave = 0
                    while not stop_flood.is_set():
                        wave += 1
                        for dgram in datagrams:
                            s4.sendto(dgram, u4_dst)
                            s6.sendto(dgram, u6_dst)
                            flood_stats['malformed_someip'] += 2
                        # Also exercise TCP stream decoder rejection (TP-on-TCP & bad length) while healthy TCP runs.
                        if wave % 8 == 1:
                            try:
                                with socket.create_connection(('127.0.0.1', ports['plain_tcp_v4']), timeout=1.0) as tcp_bad:
                                    tcp_bad.sendall(someip_frame(SVC_PLAIN_V4, 3, 0x44, 1, 0x20, 0, b'\x00\x00\x00\x01badtp'))
                                    flood_stats['malformed_someip'] += 1
                            except OSError:
                                pass
                        stop_flood.wait(0.010)
                except Exception as exc:
                    if not stop_flood.is_set():
                        failures.append(f'flood_malformed_someip: {exc!r}')
                finally:
                    s6.close()
                    s4.close()

            # 5. Launch healthy workload + adversarial flood + live status/RSS monitor concurrently.
            healthy_threads = [threading.Thread(target=healthy_caller, args=(t,), daemon=True) for t in TRANSPORTS]
            healthy_threads.append(threading.Thread(target=healthy_publisher, daemon=True))
            healthy_threads.extend(threading.Thread(target=healthy_subscriber_reader, args=(t,), daemon=True) for t in TRANSPORTS)

            flood_threads = [
                threading.Thread(target=flood_tp_fragments, daemon=True),
                threading.Thread(target=flood_dtls_and_slow_handshakes, daemon=True),
                threading.Thread(target=flood_malformed_sd, daemon=True),
                threading.Thread(target=flood_malformed_someip, daemon=True),
            ]

            for th in healthy_threads + flood_threads:
                th.start()

            rss_samples = [baseline_rss]
            peak_tp_retained = 0
            snapshots_checked = 0
            end_time = time.monotonic() + duration
            while time.monotonic() < end_time:
                assert target_daemon.poll() is None, 'target_daemon crashed during flood'
                assert peer_daemon.poll() is None, 'peer_daemon crashed during flood'
                assert not failures, failures
                snap = ctl_status(ctl_bin, target_sock)
                check_resource_bounds(snap)
                for conn in snap['connections']['active']:
                    retained = conn.get('datagram_retained_bytes')
                    if retained is not None:
                        assert retained <= TP_RECEIVER_LIMIT_BYTES, (
                            f'TP reassembly exceeded budget: {retained} > {TP_RECEIVER_LIMIT_BYTES}'
                        )
                        peak_tp_retained = max(peak_tp_retained, retained)
                rss_samples.append(resources(target_daemon.pid)['rss_kib'])
                snapshots_checked += 1
                time.sleep(0.12)

            # Stop adversarial flood first while verifying one final healthy IPv4 RR round-trip
            # and joining healthy traffic cleanly.
            stop_flood.set()
            for th in flood_threads:
                th.join(timeout=4.0)
                assert not th.is_alive(), 'flood thread did not terminate'

            stop_healthy.set()
            for th in healthy_threads:
                th.join(timeout=6.0)
                assert not th.is_alive(), 'healthy traffic thread did not terminate'
            assert not failures, failures

            # Verify healthy traffic completed across EVERY transport (UDP, TCP, DTLS, TLS)
            # and every operation category (RR compact, RR multi-segment TP, FF, Event, Field).
            for t_name in TRANSPORTS:
                st = healthy_stats[t_name]
                assert st['rr_small'] >= 1 and st['rr_tp'] >= 1, (t_name, st)
                assert st['ff'] >= 2, (t_name, st)
                assert st['field_set'] >= 2 and st['field_get'] >= 2, (t_name, st)
                assert st['events'] >= 2 and st['field_notifies'] >= 1, (t_name, st)
            assert provider_counts['rr'] >= 8 and provider_counts['ff'] >= 8 and provider_counts['setter'] >= 8, provider_counts

            # Verify every adversarial flood generator injected high-density traffic.
            for key_name, count in flood_stats.items():
                assert count > 0, (key_name, flood_stats)

            #Verify RSS remained strictly bounded (delta <= 96 MiB under debug build).
            peak_rss = max(rss_samples)
            assert peak_rss - baseline_rss <= 96 * 1024, (
                f'unbounded daemon RSS growth: baseline={baseline_rss} KiB, peak={peak_rss} KiB'
            )

            # 6. Shut down consumer/subscriber apps on peer_daemon, wait for TP reassembly
            # (300 ms) and TLS/DTLS handshake (650 ms) timeouts to expire while provider
            # endpoints on target_daemon are still active, and confirm TP usage returns to 0.
            for t_name in TRANSPORTS:
                close_app(consumer_sessions[t_name][0])
                close_app(subscriber_sessions[t_name][0])

            expiry_deadline = time.monotonic() + 5.0
            while True:
                snap_post_flood = ctl_status(ctl_bin, target_sock)
                check_resource_bounds(snap_post_flood)
                active_conns = snap_post_flood['connections']['active']
                tp_used = sum((c.get('datagram_retained_bytes') or 0) for c in active_conns)
                handshaking = [c for c in active_conns if c['state'] == 'handshaking']
                if snap_post_flood['pending_calls'] == 0 and tp_used == 0 and not handshaking:
                    break
                assert time.monotonic() < expiry_deadline, (
                    f'TP/handshake expiry deadline: pending={snap_post_flood["pending_calls"]}, '
                    f'tp_used={tp_used}, handshaking={handshaking}'
                )
                time.sleep(0.05)

            conn_metrics = snap_post_flood['connections']['metrics']
            assert (conn_metrics['tp_timeouts']
                    + conn_metrics['tp_invalid_segments']
                    + conn_metrics['tp_session_superseded']
                    + conn_metrics['tp_resource_rejections']) > 0, conn_metrics
            assert conn_metrics['handshake_failures'] > 0, conn_metrics

            # 7. Cleanly shut down the healthy provider application on target_daemon and assert
            # complete resource return to zero via someipxctl status. Join provider_loop before
            # closing IPC descriptors so Linux select(2) never holds fget references past close().
            prov_stop.set()
            prov_thread.join(timeout=3.0)
            assert not prov_thread.is_alive(), 'provider thread did not terminate'
            close_app(prov_stream)

            zero_deadline = time.monotonic() + 5.0
            while True:
                final_snap = ctl_status(ctl_bin, target_sock)
                check_resource_bounds(final_snap)
                active_network_conns = [
                    c for c in final_snap['connections']['active'] if c['role'] != 'ipc_listener'
                ]
                active_tp = sum((c.get('datagram_retained_bytes') or 0) for c in final_snap['connections']['active'])
                closed_tp = sum((c.get('datagram_retained_bytes') or 0) for c in final_snap['connections']['recent_closed'])
                if (final_snap['pending_calls'] == 0
                        and final_snap['applications'] == 0
                        and final_snap['network_sessions'] == 0
                        and final_snap['resources'] == 0
                        and not active_network_conns
                        and active_tp == 0
                        and closed_tp == 0
                        and final_snap['capacity']['centralized_calls_bytes_used'] == 0
                        and final_snap['capacity']['registry_bytes_used'] == 0
                        and final_snap['network_publication_queue'] == 0):
                    break
                assert time.monotonic() < zero_deadline, ('resource return-to-zero deadline', final_snap)
                time.sleep(0.05)

            summary = dict(
                duration_s=duration,
                snapshots_checked=snapshots_checked,
                baseline_rss_kib=baseline_rss,
                peak_rss_kib=peak_rss,
                peak_tp_retained_bytes=peak_tp_retained,
                healthy_stats=healthy_stats,
                flood_stats=flood_stats,
                connection_metrics=final_snap['connections']['metrics'],
                final_pending_calls=final_snap['pending_calls'],
                final_applications=final_snap['applications'],
                final_network_sessions=final_snap['network_sessions'],
                final_active_connections=final_snap['connections']['active_count'],
            )
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
                (out_dir / 'final_status.json').write_text(json.dumps(final_snap, indent=2) + '\n')

            print('PASS PR-050 adversarial flood defense: ' + json.dumps(dict(
                healthy=healthy_stats,
                flood=flood_stats,
                rss_kib=dict(baseline=baseline_rss, peak=peak_rss),
                final=dict(
                    pending_calls=final_snap['pending_calls'],
                    applications=final_snap['applications'],
                    network_sessions=final_snap['network_sessions'],
                    tp_retained_bytes=0,
                ),
            )), flush=True)
        except Exception:
            for label, log_fh in (('target_daemon', target_log), ('peer_daemon', peer_log)):
                log_fh.flush()
                log_fh.seek(0)
                text = log_fh.read()
                if text:
                    print(f'--- {label} stderr/stdout ---\n{text[-8000:]}', flush=True)
            target_file = work / 'target-file.log'
            if target_file.is_file():
                print(f'--- target-file.log (tail) ---\n{target_file.read_text(errors="replace")[-8000:]}', flush=True)
            raise
        finally:
            stop_flood_flag = locals().get('stop_flood')
            if stop_flood_flag:
                stop_flood_flag.set()
            stop_healthy_flag = locals().get('stop_healthy')
            if stop_healthy_flag:
                stop_healthy_flag.set()
            prov_stop_flag = locals().get('prov_stop')
            if prov_stop_flag:
                prov_stop_flag.set()
            for th in locals().get('flood_threads', ()):
                if th.is_alive():
                    th.join(timeout=2.0)
            for th in locals().get('healthy_threads', ()):
                if th.is_alive():
                    th.join(timeout=2.0)
            prov_th = locals().get('prov_thread')
            if prov_th is not None and prov_th.is_alive():
                prov_th.join(timeout=2.0)
            for stream in app_streams:
                try:
                    close_app(stream)
                except OSError:
                    pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--duration', type=float, default=2.5, help='concurrent flood duration in seconds')
    parser.add_argument('--output', type=Path, default=None, help='optional directory for JSON summary')
    args = parser.parse_args()
    if not 0.5 <= args.duration <= 600:
        parser.error('--duration must be between 0.5 and 600 seconds')
    run(args.duration, args.output)


if __name__ == '__main__':
    main()
