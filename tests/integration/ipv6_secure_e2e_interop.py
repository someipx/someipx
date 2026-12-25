#!/usr/bin/env python3
"""Independent-peer IPv6 + TLS/DTLS + AUTOSAR E2E combined interoperability test (PR-063).

Builds a standalone Python + OpenSSL peer that does NOT link or import any someipx
Rust/C libraries or internal Python test codecs. Implements independent SOME/IP and
SOME/IP-TP framing, IPv6 SOME/IP-SD Find/Offer/Subscribe/SubscribeAck encoding and
decoding, and independent AUTOSAR E2E protection and verification:
  - Standard (Ordinary) E2E Profile P04 (CRC-32P4 covering the 8-byte SOME/IP upper
    header Request ID..Return Code + 12-byte E2E header + business payload);
  - Method-specific E2E Profiles P07m (CRC-64-ECMA + 24-byte header with 28-bit
    Source ID and 4-bit Message Type) and P04m (CRC-32P4 + 16-byte method header).

Verifies over IPv6 on both TLS (TCP) and DTLS 1.2 (UDP) encrypted links:
  1. Bidirectional interoperability with someipxd + BOTH Rust and C99 applications
     (Request-Response and Event notifications in both directions, including
     multi-segment SOME/IP-TP payloads over IPv6 DTLS);
  2. Certificate mismatch (wrong SAN) and untrusted CA fail-closed rejection on
     IPv6 [::1] TLS and DTLS in both client and server roles;
  3. E2E corruption/tamper injection (bad CRC, modified protected payload byte, and
     modified 8-byte SOME/IP header prefix) and sequence counter jump injection,
     verifying exact E2E check/state-machine error reporting and clean recovery to
     (Ok, Valid) on subsequent well-formed frames.
"""
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import platform
import queue
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def setup_ipv6_environment():
    """Return (interface, address) for IPv6 multicast SD + TLS/DTLS testing.

    On macOS, `lo0` supports IPv6 multicast natively on `::1`.
    On Linux, `lo` lacks multicast, so enter `scripts/with-ipv6-test-network.sh`
    (which brings up `lo` (`::1`) and multicast-capable `sx-test0` (`fd42::1`)).
    """
    if sys.platform.startswith('linux'):
        if 'SOMEIPX_TEST_IPV6_INTERFACE' not in os.environ:
            helper = ROOT / 'scripts/with-ipv6-test-network.sh'
            os.execvp('sh', ['sh', str(helper), sys.executable, *sys.argv])
        return os.environ['SOMEIPX_TEST_IPV6_INTERFACE'], 'fd42::1'
    return 'lo0', '::1'


INTERFACE, IPV6_ADDR = setup_ipv6_environment()
IF_INDEX = socket.if_nametoindex(INTERFACE)

SERVICE_ID = 0x6301
INSTANCE_ID = 1
MAJOR_VER = 1
MINOR_VER = 0
EVENT_ID = 0x8001
EVENTGROUP_ID = 1

METHOD_P04 = 1     # Standard E2E Profile P04 (8-byte SOME/IP header prefix + payload), on_error="deliver"
METHOD_P07M = 2    # Method E2E Profile P07m (CRC-64-ECMA + Source ID), on_error="deliver"
METHOD_P04M = 3    # Method E2E Profile P04m (CRC-32P4 + Source ID), on_error="reply"

DATA_ID_P04 = 0x630101
DATA_ID_P07M = 0x630102
DATA_ID_P04M = 0x630103
DATA_ID_EVENT_P04 = 0x638001
PEER_SOURCE_ID = 0x13579

SD_SERVICE_ID = 0xFFFF
SD_METHOD_ID = 0x8100

MSG_REQUEST = 0x00
MSG_NOTIFICATION = 0x02
MSG_RESPONSE = 0x80
MSG_ERROR = 0x81
TP_FLAG = 0x20

RC_OK = 0x00
RC_E2E_WRONG_SEQUENCE = 0x0C
RC_E2E_ERROR = 0x0D

E2E_KIND_REQUEST = 0
E2E_KIND_RESPONSE = 4
E2E_KIND_ERROR = 5

SM_TOML = (
    'state_machine = { window_size_valid = 3, window_size_init = 2, window_size_invalid = 2, '
    'min_ok_state_valid = 1, min_ok_state_init = 1, min_ok_state_invalid = 1, '
    'max_error_state_init = 0, max_error_state_valid = 0, max_error_state_invalid = 0 }'
)


# ---------------------------------------------------------------------------
# Independent AUTOSAR E2E CRC & Profile Implementations (zero someipx imports)
# ---------------------------------------------------------------------------

def _build_reflected_crc_table(poly_reflected: int, mask: int) -> list:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = ((crc >> 1) ^ poly_reflected) if (crc & 1) else (crc >> 1)
        table.append(crc & mask)
    return table


# AUTOSAR CRC-32P4: polynomial 0xF4ACFB13 (reflected 0xC8DF352F), init/xor 0xFFFFFFFF.
_CRC32_P4_TABLE = _build_reflected_crc_table(0xC8DF352F, 0xFFFFFFFF)
# AUTOSAR CRC-64-ECMA: polynomial 0x42F0E1EBA9EA3693 (reflected 0xC96C5795D7870F42), init/xor 0xFFFFFFFFFFFFFFFF.
_CRC64_ECMA_TABLE = _build_reflected_crc_table(0xC96C5795D7870F42, 0xFFFFFFFFFFFFFFFF)


def crc32_p4(data: bytes) -> int:
    crc = 0xFFFFFFFF
    table = _CRC32_P4_TABLE
    for byte in data:
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def crc64_ecma(data: bytes) -> int:
    crc = 0xFFFFFFFFFFFFFFFF
    table = _CRC64_ECMA_TABLE
    for byte in data:
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return (crc ^ 0xFFFFFFFFFFFFFFFF) & 0xFFFFFFFFFFFFFFFF


def someip_upper_prefix(client_id: int, session_id: int, major: int,
                        msg_type: int, return_code: int) -> bytes:
    """8-byte SOME/IP upper header (Request ID .. Return Code) covered by Ordinary E2E Profiles."""
    return struct.pack('!HHBBBB', client_id, session_id, 1, major, msg_type & ~TP_FLAG, return_code)


def e2e_p04_protect(prefix8: bytes, data_id: int, counter: int, payload: bytes) -> bytes:
    """AUTOSAR E2E Profile 4 (Ordinary): 12-byte header [len:u16, ctr:u16, id:u32, crc32p4:u32]."""
    assert len(prefix8) == 8
    total_len = 8 + 12 + len(payload)
    head_pre_crc = struct.pack('!HHI', total_len, counter & 0xFFFF, data_id)
    crc = crc32_p4(prefix8 + head_pre_crc + payload)
    return head_pre_crc + struct.pack('!I', crc) + payload


def e2e_p04_verify(prefix8: bytes, data_id: int, protected: bytes):
    """Verify AUTOSAR E2E Profile 4 payload; return (counter, business_payload)."""
    assert len(prefix8) == 8
    if len(protected) < 12:
        raise ValueError(f'P04 payload shorter than 12 bytes ({len(protected)})')
    total_len, counter, got_id, got_crc = struct.unpack('!HHII', protected[:12])
    body = protected[12:]
    if total_len != 8 + len(protected):
        raise ValueError(f'P04 length mismatch: header={total_len} actual={8 + len(protected)}')
    if got_id != data_id:
        raise ValueError(f'P04 Data ID mismatch: got={got_id:#x} expected={data_id:#x}')
    expected_crc = crc32_p4(prefix8 + protected[:8] + body)
    if got_crc != expected_crc:
        raise ValueError(f'P04 CRC mismatch: got={got_crc:#010x} expected={expected_crc:#010x}')
    return counter, body


def e2e_p07m_protect(data_id: int, counter: int, source_id: int, kind: int, payload: bytes) -> bytes:
    """AUTOSAR E2E Profile 7m (Method): 24-byte header [crc64:u64, len:u32, ctr:u32, id:u32, (kind<<28)|src:u32]."""
    assert 0 <= source_id <= 0x0FFFFFFF
    total_len = 24 + len(payload)
    meta = struct.pack('!IIII', total_len, counter & 0xFFFFFFFF, data_id, ((kind & 0xF) << 28) | source_id)
    crc = crc64_ecma(meta + payload)
    return struct.pack('!Q', crc) + meta + payload


def e2e_p07m_verify(data_id: int, expected_kind: int, protected: bytes):
    """Verify AUTOSAR E2E Profile 7m payload; return (counter, source_id, business_payload)."""
    if len(protected) < 24:
        raise ValueError(f'P07m payload shorter than 24 bytes ({len(protected)})')
    got_crc, total_len, counter, got_id, src_word = struct.unpack('!QIIII', protected[:24])
    body = protected[24:]
    if total_len != len(protected):
        raise ValueError(f'P07m length mismatch: header={total_len} actual={len(protected)}')
    if got_id != data_id:
        raise ValueError(f'P07m Data ID mismatch: got={got_id:#x} expected={data_id:#x}')
    got_kind = (src_word >> 28) & 0xF
    source_id = src_word & 0x0FFFFFFF
    if got_kind != expected_kind:
        raise ValueError(f'P07m MethodKind mismatch: got={got_kind} expected={expected_kind}')
    expected_crc = crc64_ecma(protected[8:24] + body)
    if got_crc != expected_crc:
        raise ValueError(f'P07m CRC mismatch: got={got_crc:#018x} expected={expected_crc:#018x}')
    return counter, source_id, body


def e2e_p04m_protect(data_id: int, counter: int, source_id: int, kind: int, payload: bytes) -> bytes:
    """AUTOSAR E2E Profile 4m (Method): 16-byte header [len:u16, ctr:u16, id:u32, crc32p4:u32, (kind<<28)|src:u32]."""
    assert 0 <= source_id <= 0x0FFFFFFF
    total_len = 16 + len(payload)
    pre = struct.pack('!HHI', total_len, counter & 0xFFFF, data_id)
    post = struct.pack('!I', ((kind & 0xF) << 28) | source_id)
    crc = crc32_p4(pre + post + payload)
    return pre + struct.pack('!I', crc) + post + payload


def e2e_p04m_verify(data_id: int, expected_kind: int, protected: bytes):
    """Verify AUTOSAR E2E Profile 4m payload; return (counter, source_id, business_payload)."""
    if len(protected) < 16:
        raise ValueError(f'P04m payload shorter than 16 bytes ({len(protected)})')
    total_len, counter, got_id, got_crc, src_word = struct.unpack('!HHIII', protected[:16])
    body = protected[16:]
    if total_len != len(protected):
        raise ValueError(f'P04m length mismatch: header={total_len} actual={len(protected)}')
    if got_id != data_id:
        raise ValueError(f'P04m Data ID mismatch: got={got_id:#x} expected={data_id:#x}')
    got_kind = (src_word >> 28) & 0xF
    source_id = src_word & 0x0FFFFFFF
    if got_kind != expected_kind:
        raise ValueError(f'P04m MethodKind mismatch: got={got_kind} expected={expected_kind}')
    expected_crc = crc32_p4(protected[:8] + protected[12:16] + body)
    if got_crc != expected_crc:
        raise ValueError(f'P04m CRC mismatch: got={got_crc:#010x} expected={expected_crc:#010x}')
    return counter, source_id, body


# ---------------------------------------------------------------------------
# Independent SOME/IP, SOME/IP-TP, and IPv6 SOME/IP-SD Wire Codec
# ---------------------------------------------------------------------------

def encode_someip(service: int, method: int, client: int, session: int,
                  msg_type: int, return_code: int, payload: bytes,
                  pv: int = 1, iv: int = MAJOR_VER) -> bytes:
    return struct.pack(
        '!HHIHHBBBB',
        service, method, 8 + len(payload), client, session, pv, iv, msg_type, return_code,
    ) + payload


def segment_someip_for_transport(transport: str, service: int, method: int,
                                 client: int, session: int, msg_type: int,
                                 return_code: int, payload: bytes) -> list:
    """Encode one logical SOME/IP message, using SOME/IP-TP segments on DTLS when > 1024 B."""
    if transport == 'tls' or len(payload) <= 1024:
        return [encode_someip(service, method, client, session, msg_type, return_code, payload)]
    assert session != 0, 'SOME/IP-TP requires non-zero session_id'
    chunk_size = 1024  # Multiple of 16 and safely within DTLS 1.2 1400-byte MTU record budget
    segments = []
    for offset in range(0, len(payload), chunk_size):
        piece = payload[offset:offset + chunk_size]
        more = 1 if (offset + len(piece) < len(payload)) else 0
        tp_word = struct.pack('!I', (offset & ~0xF) | more)
        segments.append(encode_someip(
            service, method, client, session, msg_type | TP_FLAG, return_code, tp_word + piece,
        ))
    return segments


class IndependentSomeipDecoder:
    """Reassembles SOME/IP stream bytes (TLS) and SOME/IP-TP datagrams (DTLS)."""
    def __init__(self):
        self.buf = bytearray()
        self.tp_buffers = {}

    def feed(self, raw: bytes) -> list:
        self.buf.extend(raw)
        messages = []
        while len(self.buf) >= 16:
            svc, method, length, cid, ses, pv, iv, mtype, rc = struct.unpack('!HHIHHBBBB', self.buf[:16])
            assert pv == 1 and length >= 8, (svc, method, length, pv, iv)
            frame_end = 8 + length
            if len(self.buf) < frame_end:
                break
            body = bytes(self.buf[16:frame_end])
            del self.buf[:frame_end]
            base_type = mtype & ~TP_FLAG
            if mtype & TP_FLAG:
                assert len(body) > 4, 'truncated SOME/IP-TP header'
                tp_word = struct.unpack('!I', body[:4])[0]
                offset = tp_word & ~0xF
                more = tp_word & 0x1
                seg_data = body[4:]
                if more:
                    assert len(seg_data) % 16 == 0, len(seg_data)
                key = (svc, method, cid, iv, base_type)
                entry = self.tp_buffers.get(key)
                if entry is None or entry['session'] != ses:
                    entry = {'session': ses, 'parts': {}, 'total': None}
                    self.tp_buffers[key] = entry
                entry['parts'][offset] = seg_data
                if not more:
                    entry['total'] = offset + len(seg_data)
                if entry['total'] is None:
                    continue
                pos = 0
                ordered = []
                for off in sorted(entry['parts']):
                    if off != pos:
                        break
                    chunk = entry['parts'][off]
                    ordered.append(chunk)
                    pos += len(chunk)
                if pos != entry['total']:
                    continue
                body = b''.join(ordered)
                del self.tp_buffers[key]
            messages.append(dict(
                service=svc,
                method=method,
                client=cid,
                session=ses,
                pv=pv,
                iv=iv,
                msg_type=base_type,
                return_code=rc,
                prefix=struct.pack('!HHBBBB', cid, ses, pv, iv, base_type, rc),
                payload=body,
            ))
        return messages


def sd_service_entry(entry_type: int, service: int, instance: int, major: int,
                     ttl: int, minor: int = 0, index1: int = 0, count1: int = 0) -> bytes:
    return (
        struct.pack('!BBBBHHB', entry_type, index1, 0, (count1 & 0xF) << 4, service, instance, major)
        + ttl.to_bytes(3, 'big')
        + struct.pack('!I', minor)
    )


def sd_eventgroup_entry(entry_type: int, service: int, instance: int, major: int,
                        ttl: int, eventgroup: int, counter: int = 0,
                        index1: int = 0, count1: int = 0) -> bytes:
    return (
        struct.pack('!BBBBHHB', entry_type, index1, 0, (count1 & 0xF) << 4, service, instance, major)
        + ttl.to_bytes(3, 'big')
        + struct.pack('!HH', counter & 0x0F, eventgroup)
    )


def sd_ipv6_option(opt_type: int, ipv6_text: str, port: int, l4_proto: int) -> bytes:
    addr_bytes = ipaddress.IPv6Address(ipv6_text.split('%')[0]).packed
    return struct.pack('!HBB16sBBH', 21, opt_type, 0, addr_bytes, 0, l4_proto, port)


def encode_sd_packet(entries: list, options: list, session: int, flags: int = 0xC0) -> bytes:
    entries_blob = b''.join(entries)
    options_blob = b''.join(options)
    sd_payload = (
        struct.pack('!B3xI', flags, len(entries_blob))
        + entries_blob
        + struct.pack('!I', len(options_blob))
        + options_blob
    )
    return encode_someip(SD_SERVICE_ID, SD_METHOD_ID, 0, session, MSG_NOTIFICATION, 0, sd_payload, pv=1, iv=1)


def decode_sd_packet(raw: bytes) -> dict:
    if len(raw) < 28:
        raise ValueError('short SD packet')
    svc, method, length, cid, ses, pv, iv, mtype, rc = struct.unpack('!HHIHHBBBB', raw[:16])
    if (svc, method, pv, iv, mtype, rc) != (SD_SERVICE_ID, SD_METHOD_ID, 1, 1, MSG_NOTIFICATION, 0):
        raise ValueError('not a valid SOME/IP-SD header')
    if 8 + length != len(raw):
        raise ValueError('SD SOME/IP length mismatch')
    body = raw[16:]
    flags = body[0]
    entries_len = struct.unpack('!I', body[4:8])[0]
    entries_end = 8 + entries_len
    if entries_len % 16 != 0 or entries_end + 4 > len(body):
        raise ValueError('invalid SD entries length')
    entries = []
    for off in range(8, entries_end, 16):
        chunk = body[off:off + 16]
        etype, idx1, idx2, counts, esvc, einst, emaj = struct.unpack('!BBBBHHB', chunk[:9])
        ttl = int.from_bytes(chunk[9:12], 'big')
        item = dict(
            type=etype, index1=idx1, index2=idx2,
            count1=(counts >> 4) & 0xF, count2=counts & 0xF,
            service=esvc, instance=einst, major=emaj, ttl=ttl,
        )
        if etype in (0x00, 0x01):
            item['minor'] = struct.unpack('!I', chunk[12:16])[0]
        elif etype in (0x06, 0x07):
            reserved_counter, egroup = struct.unpack('!HH', chunk[12:16])
            item['counter'] = reserved_counter & 0x0F
            item['eventgroup'] = egroup
        entries.append(item)
    opts_len = struct.unpack('!I', body[entries_end:entries_end + 4])[0]
    if entries_end + 4 + opts_len != len(body):
        raise ValueError('invalid SD options length')
    options = []
    pos = entries_end + 4
    while pos < len(body):
        olen, otype = struct.unpack('!HB', body[pos:pos + 3])
        end = pos + 3 + olen
        if end > len(body):
            raise ValueError('truncated SD option')
        opt = dict(type=otype, length=olen)
        if otype in (0x06, 0x16, 0x26):
            if olen != 21:
                raise ValueError(f'invalid IPv6 SD option length {olen}')
            addr_raw = body[pos + 4:pos + 20]
            proto = body[pos + 21]
            port = struct.unpack('!H', body[pos + 22:pos + 24])[0]
            opt.update(address=str(ipaddress.IPv6Address(addr_raw)), protocol=proto, port=port)
        options.append(opt)
        pos = end
    return dict(session=ses, flags=flags, entries=entries, options=options)


# ---------------------------------------------------------------------------
# Tooling, Certificate Generation & Helper Binary Compilation
# ---------------------------------------------------------------------------

def detect_openssl() -> str:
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


def resolve_openssl_prefix(openssl_cli: str) -> Path:
    if 'OPENSSL_DIR' in os.environ:
        return Path(os.environ['OPENSSL_DIR'])
    resolved = shutil.which(openssl_cli) or openssl_cli
    candidate = Path(resolved).resolve().parent.parent
    if (candidate / 'include/openssl/ssl.h').is_file():
        return candidate
    if platform.system() == 'Darwin':
        for fallback in ('/opt/homebrew/opt/openssl@3',
                         '/usr/local/opt/openssl@3',
                         '/opt/homebrew/opt/openssl@4',
                         '/usr/local/opt/openssl@4'):
            p = Path(fallback)
            if (p / 'include/openssl/ssl.h').is_file():
                return p
    return candidate


def compile_helpers(work: Path, openssl_cli: str) -> dict:
    debug_dir = ROOT / 'target/debug'
    deps_dir = debug_dir / 'deps'
    cc = os.environ.get('CC', 'cc')

    # 1. Compile standalone non-someipx OpenSSL DTLS 1.2 IPv6 bridge (links ONLY -lssl -lcrypto).
    dtls_bridge = work / 'ipv6_dtls_bridge'
    openssl_prefix = resolve_openssl_prefix(openssl_cli)
    cc_cmd = [cc, '-std=c11', '-Wall', '-Wextra', '-Werror']
    if (openssl_prefix / 'include/openssl/ssl.h').is_file():
        cc_cmd.append(f'-I{openssl_prefix / "include"}')
    cc_cmd.append(str(HERE / 'ipv6_dtls_bridge.c'))
    for lib_sub in ('lib', 'lib64'):
        lib_dir = openssl_prefix / lib_sub
        if (lib_dir / 'libssl.dylib').is_file() or (lib_dir / 'libssl.so').is_file():
            cc_cmd.extend([f'-L{lib_dir}', f'-Wl,-rpath,{lib_dir}'])
            break
    cc_cmd.extend(['-lssl', '-lcrypto', '-o', str(dtls_bridge)])
    subprocess.run(cc_cmd, check=True)

    # 2. Compile C99 SDK application helper.
    c99_app = work / 'ipv6_e2e_app_c99'
    subprocess.run([
        cc, '-std=c99', '-pedantic', '-Wall', '-Wextra', '-Werror', '-pthread',
        '-I', str(ROOT / 'crates/sdk-c/include'),
        str(HERE / 'ipv6_e2e_app.c'),
        '-L', str(debug_dir), f'-Wl,-rpath,{debug_dir}', '-lsomeipx_sdk_c',
        '-o', str(c99_app),
    ], check=True)

    # 3. Compile Rust SDK application helper via rustc against built libsomeipx_sdk rlib.
    rust_app = work / 'ipv6_e2e_app_rs'
    cargo = os.environ.get('CARGO') or shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    rustc = os.environ.get('RUSTC') or shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc')
    meta = subprocess.run(
        [cargo, 'build', '--locked', '--offline', '-p', 'someipx-sdk', '--message-format=json'],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    sdk_rlib = None
    dep_dirs = [deps_dir]
    for raw_line in meta.stdout.splitlines():
        if not raw_line.startswith('{'):
            continue
        msg = json.loads(raw_line)
        if msg.get('reason') != 'compiler-artifact':
            continue
        for fname in msg.get('filenames', []):
            fpath = Path(fname)
            if fpath.parent not in dep_dirs:
                dep_dirs.append(fpath.parent)
            if msg.get('target', {}).get('name') == 'someipx_sdk' and fname.endswith('.rlib'):
                sdk_rlib = fpath
    assert sdk_rlib is not None and sdk_rlib.is_file(), 'cargo build -p someipx-sdk did not emit an .rlib'
    rustc_cmd = [rustc, '--edition=2024', str(HERE / 'ipv6_e2e_app.rs')]
    for dep_dir in dep_dirs:
        rustc_cmd.extend(['-L', f'dependency={dep_dir}'])
    rustc_cmd.extend(['--extern', f'someipx_sdk={sdk_rlib}', '-o', str(rust_app)])
    res = subprocess.run(rustc_cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'failed to compile ipv6_e2e_app.rs:\n{res.stderr}')

    return {
        'dtls_bridge': dtls_bridge,
        'Rust': rust_app,
        'C99': c99_app,
        'someipxd': debug_dir / 'someipxd',
        'someipxctl': debug_dir / 'someipxctl',
    }


def generate_pki(work: Path, openssl_cli: str) -> dict:
    """Create trusted CA + valid server leaf (DNS:localhost, IP:::1) + untrusted CA + untrusted leaf."""
    pki = work / 'pki'
    pki.mkdir(parents=True, exist_ok=True)

    def ossl(*args):
        subprocess.run([openssl_cli, *map(str, args)], cwd=pki, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for prefix in ('trusted_ca', 'untrusted_ca'):
        ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
             '-keyout', f'{prefix}.key', '-out', f'{prefix}.pem', '-days', '2',
             '-subj', f'/CN={prefix}',
             '-addext', 'basicConstraints=critical,CA:TRUE',
             '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
             '-addext', 'subjectKeyIdentifier=hash',
             '-addext', 'authorityKeyIdentifier=keyid,issuer')

    (pki / 'leaf.ext').write_text(
        'basicConstraints=critical,CA:FALSE\n'
        'keyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=serverAuth,clientAuth\n'
        'subjectKeyIdentifier=hash\n'
        'authorityKeyIdentifier=keyid,issuer\n'
        f'subjectAltName=DNS:localhost,IP:::1,IP:{IPV6_ADDR}\n'
    )
    ossl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
         '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost')
    ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'trusted_ca.pem', '-CAkey', 'trusted_ca.key',
         '-CAcreateserial', '-out', 'valid_leaf.pem', '-days', '2', '-extfile', 'leaf.ext')

    ossl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
         '-keyout', 'untrusted_leaf.key', '-out', 'untrusted_leaf.csr', '-subj', '/CN=localhost')
    ossl('x509', '-req', '-in', 'untrusted_leaf.csr', '-CA', 'untrusted_ca.pem',
         '-CAkey', 'untrusted_ca.key', '-CAcreateserial', '-out', 'untrusted_leaf.pem',
         '-days', '2', '-extfile', 'leaf.ext')

    return {
        'trusted_ca': pki / 'trusted_ca.pem',
        'valid_cert': pki / 'valid_leaf.pem',
        'valid_key': pki / 'leaf.key',
        'untrusted_ca': pki / 'untrusted_ca.pem',
        'untrusted_cert': pki / 'untrusted_leaf.pem',
        'untrusted_key': pki / 'untrusted_leaf.key',
    }


def reserve_ipv6_port(sock_kind: int, addr: str = IPV6_ADDR, exclude=()) -> int:
    scope = IF_INDEX if addr.startswith('fe80:') else 0
    for _ in range(64):
        with socket.socket(socket.AF_INET6, sock_kind) as s:
            s.bind((addr, 0, 0, scope))
            p = s.getsockname()[1]
            if p not in exclude:
                return p
    raise RuntimeError('unable to reserve distinct IPv6 port')


def bind_ipv6_multicast_observer(group: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if sys.platform == 'darwin':
            sock.setsockopt(socket.IPPROTO_IPV6, 125, IF_INDEX)  # IPV6_BOUND_IF
        sock.bind((group, port, 0, IF_INDEX))
        mreq = socket.inet_pton(socket.AF_INET6, group) + struct.pack('@I', IF_INDEX)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, IF_INDEX)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
        sock.settimeout(0.25)
        return sock
    except BaseException:
        sock.close()
        raise


def bind_ipv6_unicast_sd(addr: str, exclude_ports=()) -> socket.socket:
    scope = IF_INDEX if addr.startswith('fe80:') else 0
    for _ in range(64):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            sock.bind((addr, 0, 0, scope))
            if sock.getsockname()[1] in exclude_ports:
                sock.close()
                continue
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, IF_INDEX)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
            sock.settimeout(0.25)
            return sock
        except BaseException:
            sock.close()
            raise
    raise RuntimeError('unable to allocate unicast IPv6 SD socket')


# ---------------------------------------------------------------------------
# Independent IPv6 TLS / DTLS Peer Channel
# ---------------------------------------------------------------------------

def _read_pipe_exact(fd: int, size: int, deadline: float) -> bytes:
    out = bytearray()
    while len(out) < size:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError('DTLS bridge pipe read timeout')
        ready, _, _ = select.select([fd], [], [], rem)
        if not ready:
            raise TimeoutError('DTLS bridge pipe read timeout')
        chunk = os.read(fd, size - len(out))
        if not chunk:
            raise EOFError('DTLS bridge EOF')
        out.extend(chunk)
    return bytes(out)


class IndependentIpv6SecurePeer:
    """Standalone IPv6 TLS (Python ssl) and DTLS 1.2 (OpenSSL C bridge) peer."""
    def __init__(self, transport: str, *, server: bool, dtls_bridge: Path,
                 bind_addr: str = IPV6_ADDR, target=None,
                 ca_file: Path = None, cert_file: Path = None, key_file: Path = None,
                 verify_host: str = 'localhost'):
        assert transport in ('tls', 'dtls')
        self.transport = transport
        self.server = server
        self.bind_addr = bind_addr
        self.stop_event = threading.Event()
        self.ready_event = threading.Event()
        self.inbound_messages = queue.Queue()
        self.errors = queue.Queue()
        self.decoder = IndependentSomeipDecoder()
        self.send_lock = threading.Lock()
        self.io_lock = threading.Lock()
        self.listener_sock = None
        self.tls_conn = None
        self.dtls_proc = None
        self.stderr_lines = []
        self.local_port = None
        self.peer_port = None
        self.threads = []

        if transport == 'tls':
            if server:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((bind_addr, 0, 0, 0))
                sock.listen(4)
                sock.settimeout(0.2)
                self.listener_sock = sock
                self.local_port = sock.getsockname()[1]
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
                self._spawn(self._tls_accept_loop, ctx)
            else:
                raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                raw.settimeout(5.0)
                raw.bind((bind_addr, 0, 0, 0))
                self.local_port = raw.getsockname()[1]
                ctx = ssl.create_default_context(cafile=str(ca_file))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                raw.connect((target[0], target[1], 0, 0))
                try:
                    wrapped = ctx.wrap_socket(raw, server_hostname=verify_host)
                except BaseException:
                    raw.close()
                    raise
                wrapped.settimeout(0.2)
                self.tls_conn = wrapped
                self.ready_event.set()
                self._spawn(self._tls_read_loop, wrapped)
        else:
            if server:
                cmd = [str(dtls_bridge), 'server', bind_addr, '0', str(cert_file), str(key_file)]
            else:
                cmd = [str(dtls_bridge), 'client', bind_addr, '0',
                       target[0], str(target[1]), str(ca_file), verify_host or '-']
            self.dtls_proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            )
            self._spawn(self._dtls_stderr_loop)
            if server:
                self._wait_stderr_prefix('READY ', timeout=5.0)
            else:
                self._wait_stderr_prefix('ESTABLISHED ', timeout=6.0)
                self.ready_event.set()
            self._spawn(self._dtls_stdout_loop)

    def _spawn(self, fn, *args):
        th = threading.Thread(target=fn, args=args, daemon=True)
        self.threads.append(th)
        th.start()

    def _wait_stderr_prefix(self, prefix: str, timeout: float):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for line in list(self.stderr_lines):
                if line.startswith(prefix):
                    port_val = int(line.split()[1])
                    if prefix == 'READY ' or not self.server:
                        self.local_port = port_val
                    else:
                        self.peer_port = port_val
                    return
            if self.dtls_proc.poll() is not None:
                err_txt = '\n'.join(self.stderr_lines)
                raise RuntimeError(f'DTLS bridge exited ({self.dtls_proc.returncode}): {err_txt}')
            time.sleep(0.01)
        raise TimeoutError(f'timed out waiting for DTLS {prefix!r}; stderr={self.stderr_lines}')

    def _dtls_stderr_loop(self):
        fd = self.dtls_proc.stderr.fileno()
        buf = b''
        while not self.stop_event.is_set():
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                if self.dtls_proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf += chunk
            while b'\n' in buf:
                raw_line, buf = buf.split(b'\n', 1)
                line = raw_line.decode(errors='replace').strip()
                self.stderr_lines.append(line)
                if self.server and line.startswith('ESTABLISHED '):
                    self.peer_port = int(line.split()[1])
                    self.ready_event.set()

    def _dtls_stdout_loop(self):
        fd = self.dtls_proc.stdout.fileno()
        try:
            while not self.stop_event.is_set():
                ready, _, _ = select.select([fd], [], [], 0.2)
                if not ready:
                    if self.dtls_proc.poll() is not None:
                        return
                    continue
                hdr = _read_pipe_exact(fd, 4, time.monotonic() + 3.0)
                if not hdr:
                    return
                rec_len = struct.unpack('!I', hdr)[0]
                rec = _read_pipe_exact(fd, rec_len, time.monotonic() + 5.0)
                for msg in self.decoder.feed(rec):
                    self.inbound_messages.put(msg)
        except (EOFError, OSError):
            return
        except BaseException as exc:
            self.errors.put(exc)

    def _tls_accept_loop(self, ctx: ssl.SSLContext):
        while not self.stop_event.is_set():
            try:
                conn, peer_addr = self.listener_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.settimeout(5.0)
            try:
                tls_sock = ctx.wrap_socket(conn, server_side=True)
            except ssl.SSLError as exc:
                self.stderr_lines.append(f'TLS_ACCEPT_FAILED {exc}')
                conn.close()
                continue
            except OSError:
                conn.close()
                continue
            tls_sock.settimeout(0.2)
            self.peer_port = peer_addr[1]
            self.tls_conn = tls_sock
            self.ready_event.set()
            self._tls_read_loop(tls_sock)
            return

    def _tls_read_loop(self, conn: ssl.SSLSocket):
        try:
            while not self.stop_event.is_set():
                with self.io_lock:
                    has_pending = conn.pending() > 0
                if not has_pending and not select.select([conn], [], [], 0.15)[0]:
                    continue
                try:
                    with self.io_lock:
                        chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    return
                for msg in self.decoder.feed(chunk):
                    self.inbound_messages.put(msg)
        except (OSError, ssl.SSLError) as exc:
            if not self.stop_event.is_set():
                self.errors.put(exc)

    def send_someip(self, service: int, method: int, client: int, session: int,
                    msg_type: int, return_code: int, payload: bytes):
        frames = segment_someip_for_transport(
            self.transport, service, method, client, session, msg_type, return_code, payload,
        )
        assert self.ready_event.wait(timeout=6.0), f'{self.transport} association not ready'
        with self.send_lock:
            if self.transport == 'tls':
                blob = b''.join(frames)
                with self.io_lock:
                    self.tls_conn.sendall(blob)
            else:
                for frame in frames:
                    assert self.dtls_proc.poll() is None, f'DTLS bridge exited: {self.stderr_lines}'
                    framed = struct.pack('!I', len(frame)) + frame
                    self.dtls_proc.stdin.write(framed)
                    self.dtls_proc.stdin.flush()

    def recv_message(self, timeout: float = 6.0) -> dict:
        try:
            return self.inbound_messages.get(timeout=timeout)
        except queue.Empty:
            if not self.errors.empty():
                raise self.errors.get()
            raise TimeoutError(f'no SOME/IP message on {self.transport} (stderr={self.stderr_lines})')

    def close(self):
        self.stop_event.set()
        for sock in (self.tls_conn, self.listener_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if self.dtls_proc is not None:
            try:
                if self.dtls_proc.stdin:
                    self.dtls_proc.stdin.close()
            except OSError:
                pass
            if self.dtls_proc.poll() is None:
                self.dtls_proc.terminate()
                try:
                    self.dtls_proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self.dtls_proc.kill()
                    self.dtls_proc.wait(timeout=2.0)
        for th in self.threads:
            th.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Subprocess Wrapper for Rust and C99 SDK Applications
# ---------------------------------------------------------------------------

class SdkAppDriver:
    def __init__(self, binary: Path, role: str, sock_path: Path, cfg_path: Path, log_path: Path):
        self.label = f'{binary.name}:{role}'
        self.log_path = log_path
        self.log_fh = log_path.open('w+')
        self.proc = subprocess.Popen(
            [str(binary), role, str(sock_path), str(cfg_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log_fh,
            text=True, bufsize=1,
        )
        self.lines = queue.Queue()
        self.history = []
        self.reader = threading.Thread(target=self._read_stdout, daemon=True)
        self.reader.start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            clean = line.strip()
            if clean:
                self.history.append(clean)
                self.lines.put(clean)
        self.lines.put(None)

    def send_cmd(self, cmd: str):
        self.proc.stdin.write(cmd + '\n')
        self.proc.stdin.flush()

    def next_line(self, timeout: float = 8.0) -> str:
        try:
            item = self.lines.get(timeout=timeout)
        except queue.Empty:
            self.log_fh.flush()
            err = self.log_path.read_text(errors='replace')[-4000:]
            raise TimeoutError(f'{self.label} stdout timeout; history={self.history[-10:]}; stderr={err}')
        if item is None:
            self.log_fh.flush()
            err = self.log_path.read_text(errors='replace')[-4000:]
            raise EOFError(f'{self.label} exited ({self.proc.poll()}); history={self.history[-10:]}; stderr={err}')
        return item

    def close(self):
        if self.proc.poll() is None:
            try:
                self.send_cmd('QUIT')
                line = self.next_line(timeout=5.0)
                while line != 'BYE':
                    line = self.next_line(timeout=5.0)
                rc = self.proc.wait(timeout=5.0)
                assert rc == 0, f'{self.label} exited with {rc}'
            except Exception:
                if self.proc.poll() is None:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
                raise
        self.log_fh.close()


def parse_app_kv(line: str) -> dict:
    parts = line.split()
    out = {'tag': parts[0]}
    for token in parts[1:]:
        k, v = token.split('=', 1)
        out[k] = v
    return out


def make_service_toml(role: str, transport: str, sd_group: str, sd_port: int,
                      pki: dict, *, data_port: int = None, static_addr: str = None,
                      trust_key: str = 'trusted_ca', server_name: str = 'localhost',
                      interface: str = INTERFACE, local_addr: str = IPV6_ADDR) -> str:
    assert role in ('services', 'remote_services')
    assert transport in ('tls', 'dtls')
    is_consumer = (role == 'remote_services')
    port_key = 'tcp_port' if transport == 'tls' else 'udp_port'
    port_line = f'{port_key} = {data_port}\n' if data_port is not None else ''
    addr_line = f'address = "{static_addr}"\n' if static_addr is not None else ''
    src_attr = f', source_id = {PEER_SOURCE_ID}' if is_consumer else ''

    sd_section = ''
    if sd_group is not None and sd_port is not None:
        sd_section = f'''[domains.discovery]
local_port = {sd_port}
target = "[{sd_group}]:{sd_port}"
[domains.discovery.find]
initial_delay_min_ms = 0
initial_delay_max_ms = 10
repetition_base_ms = 30
repetitions = 3
[domains.discovery.offer]
initial_delay_min_ms = 0
initial_delay_max_ms = 0
repetitions = 1
repetition_base_ms = 25
cyclic_offer_ms = 80
'''

    return f'''schema_version = 1
[[domains]]
name = "v6sec"
interface = "{interface}"
address = "{local_addr}"
tp_reassembly_timeout_ms = 1000
{sd_section}[[security_profiles]]
name = "sec6"
trust_file = "{pki[trust_key]}"
certificate_file = "{pki['valid_cert']}"
private_key_file = "{pki['valid_key']}"
server_name = "{server_name}"
handshake_timeout_ms = 2500
[[{role}]]
domain = "v6sec"
service_id = {SERVICE_ID}
instance_id = {INSTANCE_ID}
major = {MAJOR_VER}
security = "sec6"
{addr_line}{port_line}groups = [{EVENTGROUP_ID}]
[[{role}.methods]]
id = {METHOD_P04}
transport = "{transport}"
e2e = {{ profile = "p04", data_id = {DATA_ID_P04}, min_data_length = 160, max_data_length = 32768, max_delta_counter = 1, on_error = "deliver", {SM_TOML} }}
[[{role}.methods]]
id = {METHOD_P07M}
transport = "{transport}"
e2e = {{ profile = "p07m", data_id = {DATA_ID_P07M}, min_data_length = 192, max_data_length = 65536, max_delta_counter = 1, on_error = "deliver", {SM_TOML}{src_attr} }}
[[{role}.methods]]
id = {METHOD_P04M}
transport = "{transport}"
e2e = {{ profile = "p04m", data_id = {DATA_ID_P04M}, min_data_length = 128, max_data_length = 8192, max_delta_counter = 1, on_error = "reply", {SM_TOML}{src_attr} }}
[[{role}.events]]
id = {EVENT_ID}
transport = "{transport}"
groups = [{EVENTGROUP_ID}]
e2e = {{ profile = "p04", data_id = {DATA_ID_EVENT_P04}, min_data_length = 160, max_data_length = 32768, max_delta_counter = 1, {SM_TOML} }}
'''


def start_daemon(stack: ExitStack, daemon_bin: Path, ctl_bin: Path, sock_path: Path, log_path: Path):
    log_fh = stack.enter_context(log_path.open('w+'))
    proc = subprocess.Popen([str(daemon_bin), '--socket', str(sock_path)], stdout=log_fh, stderr=log_fh)

    def stop():
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                rc = proc.wait(timeout=8.0)
                assert rc == 0, f'someipxd exited with {rc}'
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
                raise

    stack.callback(stop)
    deadline = time.monotonic() + 6.0
    while time.monotonic() < deadline:
        assert proc.poll() is None, f'someipxd exited early: {log_path.read_text()}'
        if sock_path.exists():
            try:
                subprocess.check_output([str(ctl_bin), '--socket', str(sock_path), 'status'], timeout=3.0)
                return proc
            except Exception:
                pass
        time.sleep(0.015)
    raise TimeoutError('someipxd startup deadline')


def ctl_snapshot(ctl_bin: Path, sock_path: Path) -> dict:
    raw = subprocess.check_output([str(ctl_bin), '--socket', str(sock_path), 'status'], timeout=5.0)
    return json.loads(raw)['Ok']['Snapshot']['value']


# ---------------------------------------------------------------------------
# Direction 1: someipxd + {Rust, C99} Provider <-> Independent Python/OpenSSL Peer
# ---------------------------------------------------------------------------

def verify_provider_direction(work: Path, bins: dict, pki: dict, language: str, transport: str):
    cell_dir = work / f'prov-{language.lower()}-{transport}'
    cell_dir.mkdir(parents=True, exist_ok=True)
    sd_group = 'ff02::4631'
    sd_port = reserve_ipv6_port(socket.SOCK_DGRAM)
    data_kind = socket.SOCK_STREAM if transport == 'tls' else socket.SOCK_DGRAM
    data_port = reserve_ipv6_port(data_kind, exclude=(sd_port,))
    l4_proto = 6 if transport == 'tls' else 17

    with ExitStack() as stack:
        sd_mcast = stack.enter_context(bind_ipv6_multicast_observer(sd_group, sd_port))
        sd_ctrl = stack.enter_context(bind_ipv6_unicast_sd(IPV6_ADDR, exclude_ports=(sd_port, data_port)))
        ctrl_port = sd_ctrl.getsockname()[1]

        ipc_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sx6p-', dir='/tmp')))
        sock_path = ipc_dir / 'd.sock'
        start_daemon(stack, bins['someipxd'], bins['someipxctl'], sock_path, cell_dir / 'daemon.log')

        cfg_path = cell_dir / 'provider.toml'
        cfg_path.write_text(make_service_toml(
            'services', transport, sd_group, sd_port, pki, data_port=data_port,
        ))
        app = SdkAppDriver(bins[language], 'provider', sock_path, cfg_path, cell_dir / 'app.log')
        stack.callback(app.close)
        assert app.next_line() == 'READY'

        # 1. Independent IPv6 SOME/IP-SD FindService -> OfferService discovery.
        sd_seq = 1
        sd_opt = sd_ipv6_option(0x26, IPV6_ADDR, ctrl_port, 17)
        find_pkt = encode_sd_packet(
            [sd_service_entry(0x00, SERVICE_ID, INSTANCE_ID, MAJOR_VER, 3, MINOR_VER)],
            [sd_opt],
            session=sd_seq,
        )
        sd_ctrl.sendto(find_pkt, (IPV6_ADDR, sd_port, 0, 0))

        discovered_port = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and discovered_port is None:
            for s in (sd_ctrl, sd_mcast):
                try:
                    dgram, _ = s.recvfrom(4096)
                except socket.timeout:
                    continue
                parsed = decode_sd_packet(dgram)
                for ent in parsed['entries']:
                    if ent['type'] == 0x01 and ent['service'] == SERVICE_ID and ent['ttl'] > 0:
                        for opt in parsed['options'][ent['index1']:ent['index1'] + ent['count1']]:
                            if opt['type'] == 0x06 and opt['protocol'] == l4_proto:
                                assert opt['address'] == IPV6_ADDR
                                discovered_port = opt['port']
                                break
        assert discovered_port == data_port, (discovered_port, data_port)

        # 2. Establish IPv6 TLS / DTLS association before SubscribeEventgroup (AUTOSAR & PR-024).
        peer = IndependentIpv6SecurePeer(
            transport, server=False, dtls_bridge=bins['dtls_bridge'],
            bind_addr=IPV6_ADDR, target=(IPV6_ADDR, discovered_port),
            ca_file=pki['trusted_ca'], verify_host='localhost',
        )
        stack.callback(peer.close)

        deadline = time.monotonic() + 5.0
        while True:
            snap = ctl_snapshot(bins['someipxctl'], sock_path)
            if any(c['role'] == 'inbound' and c['transport'] == transport and c['state'] == 'ready'
                   for c in snap['connections']['active']):
                break
            assert time.monotonic() < deadline, snap['connections']
            time.sleep(0.015)

        # 3. Independent IPv6 SOME/IP-SD SubscribeEventgroup -> SubscribeEventgroupAck.
        sd_seq += 1
        biz_opt = sd_ipv6_option(0x06, IPV6_ADDR, peer.local_port, l4_proto)
        sub_pkt = encode_sd_packet(
            [sd_eventgroup_entry(0x06, SERVICE_ID, INSTANCE_ID, MAJOR_VER, 10, EVENTGROUP_ID, index1=1, count1=1)],
            [sd_opt, biz_opt],
            session=sd_seq,
        )
        sd_ctrl.sendto(sub_pkt, (IPV6_ADDR, sd_port, 0, 0))

        got_ack = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not got_ack:
            try:
                dgram, _ = sd_ctrl.recvfrom(4096)
            except socket.timeout:
                continue
            parsed = decode_sd_packet(dgram)
            for ent in parsed['entries']:
                if ent['type'] == 0x07 and ent['service'] == SERVICE_ID and ent['eventgroup'] == EVENTGROUP_ID:
                    assert ent['ttl'] == 10, ent
                    got_ack = True
                    break
        assert got_ack, 'did not receive IPv6 SubscribeEventgroupAck'

        # 4. Standard E2E Profile P04 Request-Response + Tamper + Counter Jump + Recovery.
        client_id = 0x4201
        large_payload = bytes((i * 7 + 3) % 251 for i in range(2048))
        p04_cases = [
            # (counter, payload, mode, expected_profile, expected_state)
            # Note: two consecutive Errors (bad_crc entering Invalid, then bad_prefix while
            # already in Invalid) trigger AUTOSAR E2E SM window clear on Invalid+Error, so
            # the first valid frame with min_ok_state_invalid=1 transitions directly to Valid.
            (0, b'ipv6-p04-init',  'valid',         'Ok',            'Init'),
            (1, large_payload,     'valid',         'Ok',            'Valid'),
            (2, b'tamper-body',    'bad_crc',       'Error',         'Invalid'),
            (2, b'tamper-prefix',  'bad_prefix',    'Error',         'Invalid'),
            (2, b'recover-step-1', 'valid',         'Ok',            'Valid'),
            (3, b'recover-step-2', 'valid',         'Ok',            'Valid'),
            (6, b'counter-jump',   'valid',         'WrongSequence', 'Valid'),
            (7, b'post-jump-ok',   'valid',         'Ok',            'Valid'),
        ]
        for idx, (ctr, body, mode, exp_prof, exp_state) in enumerate(p04_cases, start=1):
            wire_prefix = someip_upper_prefix(client_id, idx, MAJOR_VER, MSG_REQUEST, RC_OK)
            if mode == 'bad_prefix':
                # Protect with forged session_id in 8-byte prefix so CRC fails against real SOME/IP header.
                forged_prefix = someip_upper_prefix(client_id, idx ^ 0xFFFF, MAJOR_VER, MSG_REQUEST, RC_OK)
                protected = e2e_p04_protect(forged_prefix, DATA_ID_P04, ctr, body)
            else:
                protected = bytearray(e2e_p04_protect(wire_prefix, DATA_ID_P04, ctr, body))
                if mode == 'bad_crc':
                    protected[-1] ^= 0x5A
                protected = bytes(protected)

            peer.send_someip(SERVICE_ID, METHOD_P04, client_id, idx, MSG_REQUEST, RC_OK, protected)
            obs = parse_app_kv(app.next_line())
            assert obs['tag'] == 'REQ' and int(obs['method']) == METHOD_P04, obs
            assert (obs['profile'], obs['state']) == (exp_prof, exp_state), (idx, mode, obs)
            if mode == 'valid':
                assert bytes.fromhex(obs['hex']) == body

            reply = peer.recv_message()
            assert (reply['service'], reply['method'], reply['client'], reply['session']) == (
                SERVICE_ID, METHOD_P04, client_id, idx
            ), reply
            if mode in ('bad_crc', 'bad_prefix'):
                # Unverified stamp produces unprotected SOME/IP ERROR + E_E2E (0x0d).
                assert reply['msg_type'] == MSG_ERROR and reply['return_code'] == RC_E2E_ERROR, reply
            else:
                assert reply['msg_type'] == MSG_RESPONSE and reply['return_code'] == RC_OK, reply
                got_ctr, got_body = e2e_p04_verify(reply['prefix'], DATA_ID_P04, reply['payload'])
                assert got_ctr == ctr and got_body == body

        # 5. Method-Specific E2E Profile P07m Request-Response + Tamper + Counter Jump + Recovery.
        p07m_cases = [
            (0, b'ipv6-p07m-init', 'valid',   'Ok',            'Init'),
            (1, large_payload,     'valid',   'Ok',            'Valid'),
            (2, b'p07m-corrupt',   'bad_crc', 'Error',         'Invalid'),
            (2, b'p07m-rec-1',     'valid',   'Ok',            'Invalid'),
            (3, b'p07m-rec-2',     'valid',   'Ok',            'Valid'),
            (7, b'p07m-jump',      'valid',   'WrongSequence', 'Valid'),
            (8, b'p07m-after-jmp', 'valid',   'Ok',            'Valid'),
        ]
        for idx, (ctr, body, mode, exp_prof, exp_state) in enumerate(p07m_cases, start=101):
            protected = bytearray(e2e_p07m_protect(DATA_ID_P07M, ctr, PEER_SOURCE_ID, E2E_KIND_REQUEST, body))
            if mode == 'bad_crc':
                # Flip a protected payload byte while keeping Source ID hint intact at bytes 20..24.
                protected[-1] ^= 0xA5
            peer.send_someip(SERVICE_ID, METHOD_P07M, client_id, idx, MSG_REQUEST, RC_OK, bytes(protected))
            obs = parse_app_kv(app.next_line())
            assert obs['tag'] == 'REQ' and int(obs['method']) == METHOD_P07M, obs
            assert (obs['profile'], obs['state']) == (exp_prof, exp_state), (idx, mode, obs)
            if mode == 'valid':
                assert bytes.fromhex(obs['hex']) == body

            reply = peer.recv_message()
            if mode == 'bad_crc':
                assert reply['msg_type'] == MSG_ERROR and reply['return_code'] == RC_E2E_ERROR, reply
            else:
                assert reply['msg_type'] == MSG_RESPONSE and reply['return_code'] == RC_OK, reply
                got_ctr, got_src, got_body = e2e_p07m_verify(DATA_ID_P07M, E2E_KIND_RESPONSE, reply['payload'])
                assert (got_ctr, got_src, got_body) == (ctr, PEER_SOURCE_ID, body)

        # 6. Method-Specific E2E Profile P04m with on_error="reply" automatic rejection & recovery.
        p04m_valid_0 = e2e_p04m_protect(DATA_ID_P04M, 0, PEER_SOURCE_ID, E2E_KIND_REQUEST, b'p04m-ok')
        peer.send_someip(SERVICE_ID, METHOD_P04M, client_id, 201, MSG_REQUEST, RC_OK, p04m_valid_0)
        obs = parse_app_kv(app.next_line())
        assert (int(obs['method']), obs['profile'], obs['state']) == (METHOD_P04M, 'Ok', 'Init')
        rep0 = peer.recv_message()
        assert rep0['msg_type'] == MSG_RESPONSE and rep0['return_code'] == RC_OK
        assert e2e_p04m_verify(DATA_ID_P04M, E2E_KIND_RESPONSE, rep0['payload']) == (0, PEER_SOURCE_ID, b'p04m-ok')

        p04m_bad = bytearray(e2e_p04m_protect(DATA_ID_P04M, 1, PEER_SOURCE_ID, E2E_KIND_REQUEST, b'bad'))
        p04m_bad[9] ^= 0xFF
        peer.send_someip(SERVICE_ID, METHOD_P04M, client_id, 202, MSG_REQUEST, RC_OK, bytes(p04m_bad))
        rep_bad = peer.recv_message()
        assert rep_bad['msg_type'] == MSG_ERROR and rep_bad['return_code'] == RC_E2E_ERROR and rep_bad['payload'] == b''

        p04m_jump = e2e_p04m_protect(DATA_ID_P04M, 5, PEER_SOURCE_ID, E2E_KIND_REQUEST, b'jump')
        peer.send_someip(SERVICE_ID, METHOD_P04M, client_id, 203, MSG_REQUEST, RC_OK, p04m_jump)
        rep_jmp = peer.recv_message()
        assert rep_jmp['msg_type'] == MSG_ERROR and rep_jmp['return_code'] == RC_E2E_WRONG_SEQUENCE
        assert e2e_p04m_verify(DATA_ID_P04M, E2E_KIND_ERROR, rep_jmp['payload']) == (5, PEER_SOURCE_ID, b'')

        p04m_rec = e2e_p04m_protect(DATA_ID_P04M, 6, PEER_SOURCE_ID, E2E_KIND_REQUEST, b'recovered')
        peer.send_someip(SERVICE_ID, METHOD_P04M, client_id, 204, MSG_REQUEST, RC_OK, p04m_rec)
        obs_rec = parse_app_kv(app.next_line())
        assert (int(obs_rec['method']), obs_rec['profile']) == (METHOD_P04M, 'Ok')
        rep_rec = peer.recv_message()
        assert e2e_p04m_verify(DATA_ID_P04M, E2E_KIND_RESPONSE, rep_rec['payload']) == (6, PEER_SOURCE_ID, b'recovered')

        # 7. Provider -> Independent Peer Event Notifications (P04 covering 8-byte notification header, including 2 KiB TP).
        for expected_ctr, ev_payload in enumerate((b'event-p04-small', large_payload, b'event-p04-after-tp')):
            app.send_cmd('PUB ' + ev_payload.hex())
            assert app.next_line() == 'PUB_OK'
            ev_msg = peer.recv_message()
            assert (ev_msg['service'], ev_msg['method'], ev_msg['client'], ev_msg['msg_type'], ev_msg['return_code']) == (
                SERVICE_ID, EVENT_ID, 0, MSG_NOTIFICATION, RC_OK
            ), ev_msg
            assert ev_msg['session'] == expected_ctr + 1, ev_msg
            got_ctr, got_body = e2e_p04_verify(ev_msg['prefix'], DATA_ID_EVENT_P04, ev_msg['payload'])
            assert got_ctr == expected_ctr and got_body == ev_payload

    print(f'PASS PR-063 IPv6 {transport.upper()} [{IPV6_ADDR}] {language} Provider <-> Independent Peer '
          f'(SD, P04 8B-prefix, P07m, P04m, DTLS/TLS TP 2048B, tamper/counter-jump & SM recovery, Events)', flush=True)


# ---------------------------------------------------------------------------
# Direction 2: {Rust, C99} Consumer + someipxd <-> Independent Python/OpenSSL Provider
# ---------------------------------------------------------------------------

class IndependentSdProvider:
    """Standalone IPv6 SOME/IP-SD OfferService + SubscribeEventgroupAck responder."""
    def __init__(self, sd_mcast: socket.socket, sd_ctrl: socket.socket,
                 sd_group: str, sd_port: int, data_port: int, l4_proto: int):
        self.sd_mcast = sd_mcast
        self.sd_ctrl = sd_ctrl
        self.sd_group = sd_group
        self.sd_port = sd_port
        self.data_port = data_port
        self.l4_proto = l4_proto
        self.stop_event = threading.Event()
        self.subscribed_event = threading.Event()
        self.subscriber_endpoint = None
        self.errors = queue.Queue()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        mcast_ses = 0
        ucast_ses = 0
        next_offer = 0.0
        sd_opt = sd_ipv6_option(0x26, IPV6_ADDR, self.sd_ctrl.getsockname()[1], 17)
        biz_opt = sd_ipv6_option(0x06, IPV6_ADDR, self.data_port, self.l4_proto)
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                if now >= next_offer:
                    mcast_ses = 1 if mcast_ses >= 0xFFFF else (mcast_ses + 1)
                    offer = encode_sd_packet(
                        [sd_service_entry(0x01, SERVICE_ID, INSTANCE_ID, MAJOR_VER, 10, MINOR_VER, index1=1, count1=1)],
                        [sd_opt, biz_opt],
                        session=mcast_ses,
                    )
                    self.sd_ctrl.sendto(offer, (self.sd_group, self.sd_port, 0, IF_INDEX))
                    next_offer = now + 0.08
                ready, _, _ = select.select([self.sd_ctrl, self.sd_mcast], [], [], max(0.005, next_offer - time.monotonic()))
                for sock in ready:
                    data, source = sock.recvfrom(4096)
                    if source[:2] == self.sd_ctrl.getsockname()[:2]:
                        continue
                    parsed = decode_sd_packet(data)
                    for ent in parsed['entries']:
                        if ent['type'] == 0x00 and ent['service'] in (SERVICE_ID, 0xFFFF):
                            ucast_ses = 1 if ucast_ses >= 0xFFFF else (ucast_ses + 1)
                            reply_target = source
                            if parsed['options'] and parsed['options'][0]['type'] == 0x26:
                                opt0 = parsed['options'][0]
                                reply_target = (opt0['address'], opt0['port'], 0, 0)
                            offer = encode_sd_packet(
                                [sd_service_entry(0x01, SERVICE_ID, INSTANCE_ID, MAJOR_VER, 10, MINOR_VER, index1=1, count1=1)],
                                [sd_opt, biz_opt],
                                session=ucast_ses,
                            )
                            self.sd_ctrl.sendto(offer, reply_target)
                        elif ent['type'] == 0x06 and ent['service'] == SERVICE_ID and ent['eventgroup'] == EVENTGROUP_ID:
                            if ent['ttl'] == 0:
                                continue
                            run_opts = parsed['options'][ent['index1']:ent['index1'] + ent['count1']]
                            ep_opts = [o for o in run_opts if o['type'] == 0x06 and o['protocol'] == self.l4_proto]
                            assert len(ep_opts) == 1, parsed
                            self.subscriber_endpoint = (ep_opts[0]['address'], ep_opts[0]['port'])
                            ucast_ses = 1 if ucast_ses >= 0xFFFF else (ucast_ses + 1)
                            ack = encode_sd_packet(
                                [sd_eventgroup_entry(0x07, SERVICE_ID, INSTANCE_ID, MAJOR_VER, ent['ttl'], EVENTGROUP_ID, counter=ent['counter'])],
                                [],
                                session=ucast_ses,
                            )
                            self.sd_ctrl.sendto(ack, source)
                            self.subscribed_event.set()
        except BaseException as exc:
            self.errors.put(exc)

    def close(self):
        self.stop_event.set()
        self.thread.join(timeout=2.0)
        if not self.errors.empty():
            raise self.errors.get()


def verify_consumer_direction(work: Path, bins: dict, pki: dict, language: str, transport: str):
    cell_dir = work / f'cons-{language.lower()}-{transport}'
    cell_dir.mkdir(parents=True, exist_ok=True)
    sd_group = 'ff02::4632'
    sd_port = reserve_ipv6_port(socket.SOCK_DGRAM)
    l4_proto = 6 if transport == 'tls' else 17

    with ExitStack() as stack:
        peer = IndependentIpv6SecurePeer(
            transport, server=True, dtls_bridge=bins['dtls_bridge'],
            bind_addr=IPV6_ADDR, cert_file=pki['valid_cert'], key_file=pki['valid_key'],
        )
        stack.callback(peer.close)

        sd_mcast = stack.enter_context(bind_ipv6_multicast_observer(sd_group, sd_port))
        sd_ctrl = stack.enter_context(bind_ipv6_unicast_sd(IPV6_ADDR, exclude_ports=(sd_port, peer.local_port)))
        sd_provider = IndependentSdProvider(sd_mcast, sd_ctrl, sd_group, sd_port, peer.local_port, l4_proto)
        stack.callback(sd_provider.close)

        ipc_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sx6c-', dir='/tmp')))
        sock_path = ipc_dir / 'd.sock'
        start_daemon(stack, bins['someipxd'], bins['someipxctl'], sock_path, cell_dir / 'daemon.log')

        cfg_path = cell_dir / 'consumer.toml'
        cfg_path.write_text(make_service_toml('remote_services', transport, sd_group, sd_port, pki))
        app = SdkAppDriver(bins[language], 'consumer', sock_path, cfg_path, cell_dir / 'app.log')
        stack.callback(app.close)
        assert app.next_line() == 'CONNECTED'

        app.send_cmd('RESOLVE 6000')
        assert app.next_line() == 'RESOLVED'
        app.send_cmd('SUB 8000')
        assert app.next_line() == 'SUB_ACTIVE'
        assert sd_provider.subscribed_event.wait(timeout=3.0)

        large_payload = bytes((i * 11 + 5) % 251 for i in range(2048))

        # 1. Consumer -> Independent Peer RR on Method 1 (Standard E2E Profile P04, 8-byte prefix).
        p04_reply_plan = [
            (b'c-p04-init',    'valid',      'Ok',            'Init'),
            (large_payload,    'valid',      'Ok',            'Valid'),
            (b'c-p04-badcrc',  'bad_crc',    'Error',         'Invalid'),
            (b'c-p04-badpref', 'bad_prefix', 'Error',         'Invalid'),
            (b'c-p04-rec1',    'valid',      'Ok',            'Valid'),
            (b'c-p04-rec2',    'valid',      'Ok',            'Valid'),
            (b'c-p04-jump',    'jump',       'WrongSequence', 'Valid'),
            (b'c-p04-ok-end',  'valid',      'Ok',            'Valid'),
        ]
        for expected_req_ctr, (payload, fault_mode, exp_prof, exp_state) in enumerate(p04_reply_plan):
            app.send_cmd(f'CALL_HEX {METHOD_P04} 5000 {payload.hex()}')
            req = peer.recv_message()
            assert (req['service'], req['method'], req['msg_type'], req['return_code']) == (
                SERVICE_ID, METHOD_P04, MSG_REQUEST, RC_OK
            ), req
            got_ctr, got_body = e2e_p04_verify(req['prefix'], DATA_ID_P04, req['payload'])
            assert got_ctr == expected_req_ctr and got_body == payload

            resp_prefix = someip_upper_prefix(req['client'], req['session'], MAJOR_VER, MSG_RESPONSE, RC_OK)
            resp_ctr = (got_ctr + 3) if fault_mode == 'jump' else got_ctr
            if fault_mode == 'bad_prefix':
                wrong_prefix = someip_upper_prefix(req['client'] ^ 1, req['session'], MAJOR_VER, MSG_RESPONSE, RC_OK)
                resp_protected = e2e_p04_protect(wrong_prefix, DATA_ID_P04, resp_ctr, got_body)
            else:
                buf = bytearray(e2e_p04_protect(resp_prefix, DATA_ID_P04, resp_ctr, got_body))
                if fault_mode == 'bad_crc':
                    buf[-1] ^= 0x3C
                resp_protected = bytes(buf)

            peer.send_someip(SERVICE_ID, METHOD_P04, req['client'], req['session'], MSG_RESPONSE, RC_OK, resp_protected)
            res = parse_app_kv(app.next_line())
            assert res['tag'] == 'CALL_RESP' and res['kind'] == 'Response' and int(res['rc']) == 0, res
            assert (res['profile'], res['state']) == (exp_prof, exp_state), (expected_req_ctr, fault_mode, res)
            if fault_mode == 'valid':
                assert bytes.fromhex(res['hex']) == payload

        # 2. Consumer -> Independent Peer RR on Method 2 (Method E2E Profile P07m).
        p07m_reply_plan = [
            (b'c-p07m-init',   'valid',   'Ok',            'Init'),
            (large_payload,    'valid',   'Ok',            'Valid'),
            (b'c-p07m-badcrc', 'bad_crc', 'Error',         'Invalid'),
            (b'c-p07m-rec1',   'valid',   'Ok',            'Invalid'),
            (b'c-p07m-rec2',   'valid',   'Ok',            'Valid'),
            (b'c-p07m-jump',   'jump',    'WrongSequence', 'Valid'),
            (b'c-p07m-ok-end', 'valid',   'Ok',            'Valid'),
        ]
        for expected_req_ctr, (payload, fault_mode, exp_prof, exp_state) in enumerate(p07m_reply_plan):
            app.send_cmd(f'CALL_HEX {METHOD_P07M} 5000 {payload.hex()}')
            req = peer.recv_message()
            assert (req['service'], req['method'], req['msg_type']) == (SERVICE_ID, METHOD_P07M, MSG_REQUEST)
            got_ctr, got_src, got_body = e2e_p07m_verify(DATA_ID_P07M, E2E_KIND_REQUEST, req['payload'])
            assert (got_ctr, got_src, got_body) == (expected_req_ctr, PEER_SOURCE_ID, payload)

            resp_ctr = (got_ctr + 4) if fault_mode == 'jump' else got_ctr
            buf = bytearray(e2e_p07m_protect(DATA_ID_P07M, resp_ctr, got_src, E2E_KIND_RESPONSE, got_body))
            if fault_mode == 'bad_crc':
                buf[-1] ^= 0x7E
            peer.send_someip(SERVICE_ID, METHOD_P07M, req['client'], req['session'], MSG_RESPONSE, RC_OK, bytes(buf))
            res = parse_app_kv(app.next_line())
            assert res['tag'] == 'CALL_RESP' and res['kind'] == 'Response' and int(res['rc']) == 0, res
            assert (res['profile'], res['state']) == (exp_prof, exp_state), (expected_req_ctr, fault_mode, res)
            if fault_mode == 'valid':
                assert bytes.fromhex(res['hex']) == payload

        # 3. Independent Peer -> Consumer Event Notifications (P04 covering 8-byte notification header,
        #    including 2 KiB SOME/IP-TP over IPv6 DTLS, tamper injection, counter jump & SM recovery).
        event_plan = [
            (0, b'ev-init',       'valid',   'Ok',            'Init'),
            (1, large_payload,    'valid',   'Ok',            'Valid'),
            (2, b'ev-bad-crc',    'bad_crc', 'Error',         'Invalid'),
            (2, b'ev-rec-1',      'valid',   'Ok',            'Invalid'),
            (3, b'ev-rec-2',      'valid',   'Ok',            'Valid'),
            (6, b'ev-jump',       'valid',   'WrongSequence', 'Valid'),
            (7, b'ev-recovered',  'valid',   'Ok',            'Valid'),
        ]
        for ses_idx, (ctr, body, fault_mode, exp_prof, exp_state) in enumerate(event_plan, start=1):
            ev_prefix = someip_upper_prefix(0, ses_idx, MAJOR_VER, MSG_NOTIFICATION, RC_OK)
            buf = bytearray(e2e_p04_protect(ev_prefix, DATA_ID_EVENT_P04, ctr, body))
            if fault_mode == 'bad_crc':
                buf[-1] ^= 0x99
            peer.send_someip(SERVICE_ID, EVENT_ID, 0, ses_idx, MSG_NOTIFICATION, RC_OK, bytes(buf))
            app.send_cmd('NEXT_EVENT 5000')
            ev = parse_app_kv(app.next_line())
            assert ev['tag'] == 'EVENT', ev
            assert (ev['profile'], ev['state']) == (exp_prof, exp_state), (ses_idx, fault_mode, ev)
            if fault_mode == 'valid':
                assert bytes.fromhex(ev['hex']) == body

    print(f'PASS PR-063 IPv6 {transport.upper()} [{IPV6_ADDR}] {language} Consumer <-> Independent Peer '
          f'(SD, P04 8B-prefix, P07m, DTLS/TLS TP 2048B, tamper/counter-jump & SM recovery, Events)', flush=True)


# ---------------------------------------------------------------------------
# Fail-Closed Certificate Mismatch & Untrusted CA Rejection on IPv6 [::1]
# ---------------------------------------------------------------------------

def verify_ipv6_certificate_rejection(work: Path, bins: dict, pki: dict):
    loopback_if = 'lo0' if platform.system() == 'Darwin' else 'lo'
    loopback_v6 = '::1'
    cert_dir = work / 'cert-rejection'
    cert_dir.mkdir(parents=True, exist_ok=True)

    for transport in ('tls', 'dtls'):
        data_kind = socket.SOCK_STREAM if transport == 'tls' else socket.SOCK_DGRAM

        # A. Inbound to someipxd on [::1]: independent peer rejects untrusted CA and wrong SAN.
        with ExitStack() as stack:
            data_port = reserve_ipv6_port(data_kind, addr=loopback_v6)
            ipc_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sx6ci-', dir='/tmp')))
            sock_path = ipc_dir / 'd.sock'
            start_daemon(stack, bins['someipxd'], bins['someipxctl'], sock_path,
                         cert_dir / f'in-{transport}-daemon.log')

            cfg_path = cert_dir / f'in-{transport}-prov.toml'
            cfg_path.write_text(make_service_toml(
                'services', transport, None, None, pki,
                data_port=data_port, interface=loopback_if, local_addr=loopback_v6,
            ))
            app = SdkAppDriver(bins['Rust'], 'provider', sock_path, cfg_path,
                               cert_dir / f'in-{transport}-app.log')
            stack.callback(app.close)
            assert app.next_line() == 'READY'

            for reason, ca_path, host in (
                ('untrusted-ca', pki['untrusted_ca'], 'localhost'),
                ('wrong-san',    pki['trusted_ca'],   'wrong.invalid'),
            ):
                rejected = False
                try:
                    bad_client = IndependentIpv6SecurePeer(
                        transport, server=False, dtls_bridge=bins['dtls_bridge'],
                        bind_addr=loopback_v6, target=(loopback_v6, data_port),
                        ca_file=ca_path, verify_host=host,
                    )
                    bad_client.close()
                except (ssl.SSLCertVerificationError, ssl.SSLError, RuntimeError):
                    rejected = True
                assert rejected, f'{transport} [::1] inbound {reason} unexpectedly succeeded'
                assert app.lines.empty(), f'provider received invocation from rejected {transport} {reason} peer'

        # B. Outbound from someipxd (+ Rust & C99 consumers) on [::1]: daemon rejects untrusted server cert & wrong SAN.
        for language, case_name, server_cert, server_key, server_name in (
            ('Rust', 'untrusted-ca', pki['untrusted_cert'], pki['untrusted_key'], 'localhost'),
            ('C99',  'wrong-san',    pki['valid_cert'],     pki['valid_key'],     'wrong.invalid'),
        ):
            with ExitStack() as stack:
                peer_server = IndependentIpv6SecurePeer(
                    transport, server=True, dtls_bridge=bins['dtls_bridge'],
                    bind_addr=loopback_v6, cert_file=server_cert, key_file=server_key,
                )
                stack.callback(peer_server.close)

                ipc_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sx6co-', dir='/tmp')))
                sock_path = ipc_dir / 'd.sock'
                start_daemon(stack, bins['someipxd'], bins['someipxctl'], sock_path,
                             cert_dir / f'out-{transport}-{language}-{case_name}-daemon.log')

                cfg_path = cert_dir / f'out-{transport}-{language}-{case_name}.toml'
                cfg_path.write_text(make_service_toml(
                    'remote_services', transport, None, None, pki,
                    data_port=peer_server.local_port, static_addr=loopback_v6,
                    server_name=server_name, interface=loopback_if, local_addr=loopback_v6,
                ))
                app = SdkAppDriver(bins[language], 'consumer', sock_path, cfg_path,
                                   cert_dir / f'out-{transport}-{language}-{case_name}-app.log')
                stack.callback(app.close)
                assert app.next_line() == 'CONNECTED'
                app.send_cmd('RESOLVE 4000')
                assert app.next_line() == 'RESOLVED'

                app.send_cmd(f'CALL_HEX {METHOD_P04} 3500 414243')
                res = parse_app_kv(app.next_line())
                assert res['tag'] == 'CALL_ERR' and res['err'] == 'Transport', (transport, language, case_name, res)
                assert peer_server.inbound_messages.empty(), 'rejected server received SOME/IP payload'

                snap = ctl_snapshot(bins['someipxctl'], sock_path)
                assert snap['connections']['metrics']['handshake_failures'] > 0, snap['connections']['metrics']
                assert snap['pending_calls'] == 0

        print(f'PASS PR-063 IPv6 [::1] {transport.upper()} fail-closed certificate rejection '
              f'(untrusted CA & SAN mismatch, inbound + outbound, Rust & C99)', flush=True)


def main():
    openssl_cli = detect_openssl()
    with tempfile.TemporaryDirectory(prefix='sx-ipv6-e2e-interop-') as tmp_raw:
        work = Path(tmp_raw)
        bins = compile_helpers(work, openssl_cli)
        pki = generate_pki(work, openssl_cli)

        for transport in ('tls', 'dtls'):
            for language in ('Rust', 'C99'):
                verify_provider_direction(work, bins, pki, language, transport)
                verify_consumer_direction(work, bins, pki, language, transport)

        verify_ipv6_certificate_rejection(work, bins, pki)


if __name__ == '__main__':
    main()
