"""IPv4 UDP/multicast and persistent TCP transport, with continuous reception.

The receiver starts before DUT control. Actual destination addresses come from
recvmsg ancillary data, never from an expected value in a test case.
"""
from dataclasses import dataclass
import select
import socket
import struct
import sys
import threading
import time

from wire import DecodeError, split_datagram


@dataclass
class Packet:
    raw: bytes
    timestamp: float
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    transport: str = 'udp'
    connection: str = ''
    sequence: int = 0

    def record(self):
        return dict(raw=self.raw.hex(), timestamp=self.timestamp,
                    source=[self.source_ip, self.source_port],
                    destination=[self.destination_ip, self.destination_port],
                    transport=self.transport, connection=self.connection,
                    sequence=self.sequence)


class Network:
    def __init__(self, config, client_ip, server_ip, sd_group, client_port):
        self.config = config
        self.client_ip, self.server_ip = client_ip, server_ip
        self.sd_group = sd_group
        self.client_port = client_port
        self.sd_port = config['sd_port']
        self.condition = threading.Condition()
        self.lock = threading.RLock()
        self.sockets = {}
        self.udp_ports = {}
        self.connections = {}
        self.memberships = set()
        self.packets = []
        self.trace = []
        self.error = None
        self.closed = False
        self.wake_read, self.wake_write = socket.socketpair()
        self.wake_read.setblocking(False)
        self.thread = None
        self.wall_offset = time.time() - time.monotonic()
        try:
            self.sd_socket = self.listen_udp(self.sd_port, [(sd_group, client_ip)])
            self.data_socket = self.listen_udp(client_port)
            for group in config['multicast_groups']:
                self.listen_udp(group['port'], [(group['address'], client_ip)])
            self.thread = threading.Thread(target=self._receive_loop, name='tc8-receive', daemon=True)
            self.thread.start()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def now():
        return time.monotonic()

    @staticmethod
    def sleep(duration):
        time.sleep(duration)

    def mark(self):
        with self.condition:
            return len(self.packets)

    def _udp_socket(self, address, port):
        key = (address, port)
        if key in self.udp_ports:
            return self.udp_ports[key]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if address != self.client_ip:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, 'SO_REUSEPORT'):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if sys.platform == 'darwin':
                sock.setsockopt(socket.IPPROTO_IP, 26, 1)  # Darwin IP_PKTINFO
                sock.setsockopt(socket.SOL_SOCKET, 0x0400, 1)  # SO_TIMESTAMP
            elif sys.platform.startswith('linux'):
                sock.setsockopt(socket.IPPROTO_IP, 8, 1)  # Linux IP_PKTINFO
                sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
            else:
                raise OSError('TC8 destination-address capture requires Linux or macOS recvmsg')
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.client_ip))
            sock.bind((address, port))
            sock.setblocking(False)
            self.udp_ports[key] = sock
            self.sockets[sock] = ('udp', b'')
            return sock
        except BaseException:
            sock.close()
            raise

    def listen_udp(self, port, groups=()):
        with self.lock:
            # A wildcard listener would occupy the DUT's unicast endpoint on a
            # shared host. Group-bound sockets also avoid stealing its replies.
            sock = self._udp_socket(self.client_ip, port)
            for group, interface in groups:
                receiver = self._udp_socket(group, port)
                membership = (port, group, interface)
                if membership not in self.memberships:
                    receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                        socket.inet_aton(group) + socket.inet_aton(interface))
                    self.memberships.add(membership)
            if self.thread:
                self.wake_write.send(b'w')
            return sock

    def connect(self, address, port):
        key = (address, port)
        with self.lock:
            if key in self.connections:
                return self.connections[key].getsockname()[1]
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.config['connect_timeout'])
            sock.bind((self.client_ip, self.config['tcp_client_port']))
            sock.connect(key)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setblocking(False)
            with self.lock:
                self.connections[key] = sock
                self.sockets[sock] = ('tcp', b'')
            self.wake_write.send(b'w')
            return sock.getsockname()[1]
        except BaseException:
            sock.close()
            raise

    def send(self, raw, address, port, transport='udp', sd=False):
        if transport == 'tcp':
            self.connect(address, port)
            sock = self.connections[(address, port)]
            # Nonblocking send with a bounded deadline; the receiver owns reads.
            remaining = memoryview(raw)
            deadline = self.now() + self.config['connect_timeout']
            while remaining:
                wait = deadline - self.now()
                if wait <= 0 or not select.select([], [sock], [], wait)[1]:
                    raise TimeoutError('TCP send timed out')
                try:
                    count = sock.send(remaining)
                except BlockingIOError:
                    continue
                if not count:
                    raise OSError('TCP peer closed during send')
                remaining = remaining[count:]
            local = sock.getsockname()
        else:
            sock = self.sd_socket if sd else self.data_socket
            # IP_PKTINFO pins the source address for both unicast and multicast.
            ancillary = [(socket.IPPROTO_IP, 26 if sys.platform == 'darwin' else 8,
                          struct.pack('=I4s4s', 0, socket.inet_aton(self.client_ip), b'\0' * 4))]
            sock.sendmsg([raw], ancillary, 0, (address, port))
            local = (self.client_ip, sock.getsockname()[1])
        self.trace.append(dict(direction='tx', raw=raw.hex(), timestamp=self.now(),
                               source=list(local), destination=[address, port], transport=transport))

    def next_packet(self, after, deadline):
        with self.condition:
            while True:
                if isinstance(self.error, DecodeError):
                    raise self.error
                if self.error:
                    raise OSError('Receiver failed: ' + str(self.error))
                if len(self.packets) > after:
                    return self.packets[after]
                remaining = deadline - self.now()
                if remaining <= 0:
                    return None
                self.condition.wait(remaining)

    def _append(self, raw, timestamp, source, destination, transport, connection=''):
        with self.condition:
            if len(self.packets) >= self.config['max_packets']:
                raise OSError('Packet capture limit exceeded')
            packet = Packet(raw, timestamp, *source, *destination, transport,
                            connection, len(self.packets) + 1)
            self.packets.append(packet)
            self.trace.append(dict(direction='rx', **packet.record()))
            self.condition.notify_all()

    def _receive_loop(self):
        try:
            while not self.closed:
                with self.lock:
                    sockets = list(self.sockets)
                ready, _, _ = select.select([self.wake_read, *sockets], [], [], 0.2)
                for sock in ready:
                    if sock is self.wake_read:
                        try:
                            sock.recv(1024)
                        except BlockingIOError:
                            pass
                        continue
                    with self.lock:
                        kind, buffer = self.sockets[sock]
                    if kind == 'udp':
                        try:
                            raw, ancillary, flags, source = sock.recvmsg(65535, 128)
                        except BlockingIOError:
                            continue
                        timestamp = None
                        if source[0] != self.server_ip:
                            continue
                        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                            raise DecodeError('UDP payload or destination metadata truncated')
                        destination = None
                        for level, typ, data in ancillary:
                            if level == socket.IPPROTO_IP:
                                if sys.platform == 'darwin' and typ == 26:
                                    destination = socket.inet_ntoa(data[8:12])
                                elif sys.platform.startswith('linux') and typ == 8:
                                    destination = socket.inet_ntoa(data[8:12])
                            if level == socket.SOL_SOCKET:
                                if sys.platform == 'darwin' and typ == 2:  # SCM_TIMESTAMP
                                    seconds, micros = struct.unpack('@qi', data[:12])
                                    timestamp = seconds + micros / 1e6 - self.wall_offset
                                elif sys.platform.startswith('linux') and typ == 35:
                                    seconds, nanos = struct.unpack('@ll', data[:16])
                                    timestamp = seconds + nanos / 1e9 - self.wall_offset
                        if timestamp is None:
                            raise OSError('Missing kernel UDP receive timestamp')
                        if destination is None:
                            raise OSError('Missing actual UDP destination address')
                        # Keep malformed data in the observation stream: decoder
                        # errors must fail a test, not disappear as a timeout.
                        try:
                            parts = split_datagram(raw)
                        except DecodeError:
                            parts = [raw]
                        for part in parts:
                            self._append(part, timestamp, source, (destination, sock.getsockname()[1]), 'udp')
                    else:
                        try:
                            raw = sock.recv(65536)
                        except BlockingIOError:
                            continue
                        if not raw:
                            if buffer:
                                raise DecodeError('TCP closed with an incomplete SOME/IP message')
                            with self.lock:
                                del self.sockets[sock]
                            # Retain the closed connection in the connection map;
                            # silently reconnecting would hide single-connection failures.
                            continue
                        timestamp = self.now()
                        buffer += raw
                        while len(buffer) >= 8:
                            size = int.from_bytes(buffer[4:8], 'big') + 8
                            if size < 16 or size > self.config['max_message_bytes']:
                                raise DecodeError('Invalid or excessive TCP SOME/IP Length')
                            if len(buffer) < size:
                                break
                            source, destination = sock.getpeername(), sock.getsockname()
                            connection = f'{destination[0]}:{destination[1]}-{source[0]}:{source[1]}'
                            self._append(buffer[:size], timestamp, source, destination, 'tcp', connection)
                            buffer = buffer[size:]
                        with self.lock:
                            self.sockets[sock] = ('tcp', buffer)
        except Exception as error:
            if not self.closed:
                with self.condition:
                    self.error = error
                    self.condition.notify_all()

    def close(self):
        self.closed = True
        if self.thread:
            self.wake_write.send(b'q')
            self.thread.join()
        for sock in set(self.sockets) | set(self.connections.values()):
            sock.close()
        self.wake_read.close()
        self.wake_write.close()
