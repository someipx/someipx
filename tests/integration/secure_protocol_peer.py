"""Independent SOME/IP framing over Python sockets and native OpenSSL DTLS."""
import os
import queue
import pathlib
import shutil
import select
import socket
import ssl
import struct
import subprocess
import threading
import time

OPENSSL = os.environ.get('OPENSSL_CLI', '/opt/homebrew/opt/openssl@3/bin/openssl'
                         if os.uname().sysname == 'Darwin' else 'openssl')


def frame(payload, method=32769, kind=2, session=1, client=0):
    return struct.pack('!HHIHHBBBB', 4660, method, len(payload)+8, client,
                       session, 1, 1, kind, 0) + payload


def fragments(payload, transport, method=32769, session=1):
    if transport not in ('udp', 'dtls') or len(payload) <= (1400 if transport == 'udp' else 1024):
        return [frame(payload, method=method, session=session)]
    size = 1392 if transport == 'udp' else 1024
    return [frame(struct.pack('!I', offset | int(offset+size < len(payload))) + payload[offset:offset+size],
                  method=method, kind=0x22, session=session)
            for offset in range(0, len(payload), size)]


class Frames:
    def __init__(self):
        self.buffer = bytearray()
        self.parts = {}

    def feed(self, data):
        self.buffer.extend(data)
        completed = []
        while len(self.buffer) >= 16:
            service, method, size, client, session, pv, iv, kind, code = struct.unpack('!HHIHHBBBB', self.buffer[:16])
            assert service == 4660 and pv == iv == 1 and size >= 8 and size <= 8*1024*1024
            total = size+8
            if len(self.buffer) < total:
                break
            payload = bytes(self.buffer[16:total]); del self.buffer[:total]
            header = dict(service=service, method=method, client=client, session=session,
                          kind=kind & ~0x20, code=code)
            if kind & 0x20:
                assert len(payload) > 4
                word = struct.unpack('!I', payload[:4])[0]
                offset, more, payload = word & ~15, word & 1, payload[4:]
                assert not more or len(payload) % 16 == 0
                key = (method, client, session, kind & ~0x20)
                parts, end = self.parts.setdefault(key, ({}, None))
                parts[offset] = payload
                if not more:
                    end = offset+len(payload)
                self.parts[key] = parts, end
                if end is None:
                    continue
                position = 0
                for start in sorted(parts):
                    if start != position:
                        break
                    position += len(parts[start])
                if position != end:
                    continue
                payload = b''.join(parts[start] for start in sorted(parts))
                del self.parts[key]
            completed.append(dict(header, payload=payload))
        return completed


class DataPeer:
    """A real peer; address is an actual socket endpoint or explicit OpenSSL bind."""
    def __init__(self, transport, certificate, key, directory, *, server, target=None, multicast=None):
        self.transport, self.server = transport, server
        self.target, self.multicast = target, multicast
        self.stop = threading.Event(); self.ready = threading.Event()
        self.messages = queue.Queue(maxsize=32); self.errors = queue.Queue()
        self.requests = []; self.sources = set(); self.accepted = 0
        self.connection = None; self.process = None; self.extra = None
        self.threads = []; self.send_lock = threading.Lock(); self.io_lock = threading.Lock(); self.notification_session = 1
        self.context = None
        self.keylog = directory / f'{transport}-{"server" if server else "client"}.keys'
        self.log_path = directory / f'{transport}-{"server" if server else "client"}.openssl.log'
        self.log = self.log_path.open('w+')
        datagram = transport in ('udp', 'dtls')
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM)
        self.socket.bind(('127.0.0.1', 0)); self.address = self.socket.getsockname()
        if transport == 'udp':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
            self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
            self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            self.socket.settimeout(.2); self.connection = self.socket; self.ready.set()
            self._thread(self._read_datagrams, self.socket)
            if multicast and not server:
                group, port = multicast
                extra = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                extra.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                extra.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                extra.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
                extra.bind(multicast)
                extra.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                 socket.inet_aton(group)+socket.inet_aton('127.0.0.1'))
                extra.settimeout(.2); self.extra = extra
                self._thread(self._read_datagrams, extra)
        elif transport == 'dtls':
            port = self.address[1]; self.socket.close()
            common = ['-dtls1_2', '-quiet', '-keylogfile', str(self.keylog)]
            if server:
                source = pathlib.Path(__file__).with_name('secure_dtls_peer.c')
                executable = directory/'dtls-peer'
                prefix = pathlib.Path(os.environ['OPENSSL_DIR']) if 'OPENSSL_DIR' in os.environ else pathlib.Path(shutil.which(OPENSSL) or OPENSSL).resolve().parent.parent
                subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                                '-I'+str(prefix/'include'), str(source), '-L'+str(prefix/'lib'),
                                '-Wl,-rpath,'+str(prefix/'lib'), '-lssl', '-lcrypto', '-o', str(executable)],
                               check=True)
                args = [str(executable), str(port), str(certificate), str(key), str(self.keylog)]
            else:
                args = [OPENSSL, 's_client', *common, '-connect', f'{target[0]}:{target[1]}',
                        '-bind', f'127.0.0.1:{port}', '-CAfile', str(certificate),
                        '-verify_hostname', 'localhost', '-verify_return_error']
            self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=self.log, bufsize=0)
            self._thread(self._read_process)
            if server:
                deadline = time.monotonic()+5
                while True:
                    assert self.process.poll() is None, self.diagnostics()
                    self.log.flush()
                    if 'READY' in self.log_path.read_text():
                        break
                    assert time.monotonic() < deadline, self.diagnostics()
                    time.sleep(.01)
        elif server:
            self.socket.listen(); self.socket.settimeout(.2)
            context = None
            if transport == 'tls':
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(certificate, key); self.context = context
            self._thread(self._accept, context)
        else:
            self.socket.settimeout(5); self.socket.connect(target)
            self.connection = self.socket
            if transport == 'tls':
                context = ssl.create_default_context(cafile=str(certificate)); self.context = context
                self.connection = context.wrap_socket(self.socket, server_hostname='localhost')
            self.connection.settimeout(.2); self.accepted = 1; self.ready.set()
            self._thread(self._read_stream, self.connection)

    def _thread(self, target, *args):
        def checked():
            try:
                target(*args)
            except (OSError, EOFError) as error:
                if not self.stop.is_set():
                    self.errors.put(error)
            except BaseException as error:
                self.errors.put(error)
        thread = threading.Thread(target=checked, daemon=True); self.threads.append(thread); thread.start()

    def _accept(self, context):
        while not self.stop.is_set():
            try:
                connection, address = self.socket.accept()
            except socket.timeout:
                continue
            self.accepted += 1
            assert self.accepted == 1, 'method and notifications opened separate physical connections'
            connection.settimeout(5)
            if context:
                connection = context.wrap_socket(connection, server_side=True)
            self.connection = connection; connection.settimeout(.2); self.sources.add(address); self.ready.set()
            self._read_stream(connection)

    def _deliver(self, decoder, data, source=None):
        if source:
            self.sources.add(source)
        for message in decoder.feed(data):
            if self.server and message['kind'] in (0, 1):
                self.requests.append((message, source))
                assert message['method'] == 1 and message['client'] != 0
                if message['kind'] == 0:
                    response = frame(message['payload'], method=1, kind=0x80,
                                     session=message['session'], client=message['client'])
                    self.send_bytes(response, target=source)
            else:
                self.messages.put(message, timeout=5)

    def _read_datagrams(self, connection):
        # Drain a burst before spending Python time on framing and reassembly.
        # The Linux UDP queue can be smaller than one test notification.
        decoder = Frames()
        batch = []
        while not self.stop.is_set():
            try:
                data, source = connection.recvfrom(65536)
                batch.append((data, source))
                # More TP segments: keep reading. Flush on the last segment,
                # idle timeout (including reordered tails), or a bounded batch.
                if len(data) >= 20 and data[14] & 0x20 and data[19] & 1 and len(batch) < 1024:
                    continue
            except socket.timeout:
                pass
            for data, source in batch:
                self._deliver(decoder, data, source)
            batch.clear()

    def _read_stream(self, connection):
        decoder = Frames()
        while not self.stop.is_set():
            try:
                with self.io_lock:
                    pending = self.transport == 'tls' and connection.pending()
                if not pending and not select.select([connection], [], [], .2)[0]:
                    continue
                with self.io_lock:
                    data = connection.recv(65536)
            except socket.timeout:
                continue
            if not data:
                return
            self._deliver(decoder, data, connection.getpeername())

    def _read_process(self):
        decoder = Frames()
        while not self.stop.is_set():
            data = os.read(self.process.stdout.fileno(), 65536)
            if not data:
                return
            self._deliver(decoder, data)

    def send_bytes(self, data, *, target=None):
        with self.send_lock:
            if self.transport == 'udp':
                self.socket.sendto(data, target or self.target)
            elif self.transport == 'dtls':
                assert self.process.poll() is None, self.diagnostics()
                if self.server:
                    data = struct.pack('!I', len(data)) + data
                self.process.stdin.write(data); self.process.stdin.flush()
            else:
                assert self.ready.wait(5), self.diagnostics()
                with self.io_lock:
                    self.connection.sendall(data)

    def notify(self, payload, method=32769, *, target=None):
        session = self.notification_session
        self.notification_session = 1 if session == 65535 else session+1
        for part in fragments(payload, self.transport, method=method, session=session):
            self.send_bytes(part, target=target)
            if self.transport in ('udp', 'dtls') and len(payload) > 1400:
                # This is a correctness fixture, not an unpaced throughput test.
                time.sleep(.0002)

    def receive(self, timeout=10):
        try:
            return self.messages.get(timeout=timeout)
        except queue.Empty:
            if not self.errors.empty():
                raise self.errors.get()
            raise TimeoutError(self.diagnostics())

    def handshake_count(self):
        if self.transport not in ('tls', 'dtls'):
            return self.accepted
        if self.transport == 'tls':
            stats = self.context.session_stats()
            side = 'accept' if self.server else 'connect'
            assert stats[side+'_renegotiate'] == 0, stats
            return stats[side+'_good']
        assert self.keylog.exists(), self.diagnostics()
        # Count handshake identities, never print the temporary key material.
        identities = {line.split()[1] for line in self.keylog.read_text().splitlines()
                      if line and not line.startswith('#')}
        return len(identities)

    def diagnostics(self):
        self.log.flush()
        return dict(transport=self.transport, server=self.server,
                    exit=None if self.process is None else self.process.poll(),
                    openssl=self.log_path.read_text(), errors=list(self.errors.queue))

    def close(self):
        self.stop.set()
        for connection in [self.connection, self.socket, self.extra]:
            if connection:
                try:
                    connection.close()
                except OSError:
                    pass
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(timeout=5)
        for thread in self.threads:
            thread.join(timeout=2)
        self.log.close()
