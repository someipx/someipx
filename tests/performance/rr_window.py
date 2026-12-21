"""Identical raw wire echo workload for cross-host stack comparisons."""
import argparse
import json
import math
import queue
import threading
import socket
import struct
import time

HEADER = struct.Struct('!HHIHHBBBB')

class WorkloadError(ValueError):
    def __init__(self,message,metrics):
        super().__init__(message)
        self.metrics=metrics


def frame(method, session, kind, body, client=0x4211):
    return HEADER.pack(0x6a61, method, len(body)+8, client, session, 1, 1, kind, 0) + body


def datagrams(data):
    while data:
        if len(data) < 16:
            raise ValueError('truncated SOME/IP header')
        header = HEADER.unpack_from(data)
        length = header[2]
        if length < 8 or len(data) < length + 8:
            raise ValueError('truncated SOME/IP body')
        yield header, data[16:length+8]
        data = data[length+8:]


_COVERAGE_BITS = {}


class Assembly:
    """Independent coverage oracle: duplicates do not inflate received length."""
    __slots__ = ('data', 'coverage', 'complete_coverage', 'final')

    def __init__(self, size):
        self.data = bytearray(size)
        # Wire offsets and nonfinal lengths are 16-byte aligned. A terminal
        # segment ends at the known size, so every covered unit is complete,
        # including the final short unit. Duplicates only set the same bits.
        self.coverage = 0
        self.complete_coverage = (1 << ((size + 15)//16)) - 1
        self.final = None

    def push(self, body):
        if len(body) <= 4:
            raise ValueError('empty TP segment')
        word, = struct.unpack_from('!I', body)
        offset, more = word & ~15, word & 1
        n = len(body) - 4
        end = offset + n
        if end > len(self.data) or (more and n % 16):
            raise ValueError('invalid TP bounds/alignment')
        if self.final is not None and end > self.final:
            raise ValueError('TP data after final length')
        if not more:
            if end != len(self.data):
                raise ValueError('unexpected TP final length')
            self.final = end
        self.data[offset:end] = memoryview(body)[4:]
        key = (offset, n)
        bit = _COVERAGE_BITS.get(key)
        if bit is None:
            bit = ((1 << ((n + 15) // 16)) - 1) << (offset // 16)
            _COVERAGE_BITS[key] = bit
        self.coverage |= bit
        return bytes(self.data) if self.final is not None and self.coverage == self.complete_coverage else None


def send_request(sock, method, sid, payload, tcp=False, client=0x4211, *, fragment_gap=0):
    if tcp or len(payload) <= 1400:
        sock.sendall(frame(method, sid, 0, payload, client))
    else:
        for offset in range(0, len(payload), 1392):
            tail = offset + 1392 < len(payload)
            sock.send(frame(method, sid, 0x20, struct.pack('!I', offset | tail) + payload[offset:offset+1392], client))
            if fragment_gap:
                time.sleep(fragment_gap)


class Receiver:
    """Drain responses during pipelined sends; bounded by the offered window.

    Otherwise a large TCP window can deadlock this client against a server that
    is correctly backpressuring its responses, measuring the client instead.
    """
    def __init__(self,sock,window,size):
        self.sock=sock
        self.stop=threading.Event()
        self.incoming=queue.Queue(maxsize=max(16,window*(size//1392+2)))
        self.thread=threading.Thread(target=self.run)
    def run(self):
        while not self.stop.is_set():
            try:item=self.sock.recv(65536)
            except OSError as error:item=error
            while not self.stop.is_set():
                try:self.incoming.put(item,timeout=.1);break
                except queue.Full:pass
            if isinstance(item,Exception) or not item:return
    def __enter__(self):self.thread.start();return self
    def recv(self):
        try:item=self.incoming.get(timeout=self.sock.gettimeout() or 3)
        except queue.Empty:raise socket.timeout('response deadline')
        if isinstance(item,Exception):raise item
        return item
    def __exit__(self,*_):
        self.stop.set()
        try:self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        self.thread.join(timeout=4)
        if self.thread.is_alive():raise RuntimeError('benchmark receiver did not terminate')


def measure(host, port, tcp, size, window, samples, timeout=3, *, warmup=None, fragment_gap=0, flow_warmup_packets=0, max_rps=None):
    if max_rps is not None and (max_rps <= 0 or window != 1):
        raise ValueError('pacing requires a positive rate and at most one request in flight')
    interval_ns = math.ceil(1_000_000_000 / max_rps) if max_rps is not None else 0
    last_start = None
    if flow_warmup_packets < 0:
        raise ValueError('flow warmup packet count must be non-negative')
    warmup = min(10, samples) if warmup is None else warmup
    prime = 0
    if not tcp and size > 1400 and window > 1 and flow_warmup_packets:
        fragments = (size + 1391) // 1392
        prime = math.ceil(flow_warmup_packets / fragments)
    if warmup < 1 or prime + warmup + samples > 65535:
        raise ValueError('warmup and sample count must fit the SOME/IP Session ID space')
    payload = bytes(i % 251 for i in range(size))
    method = 2 if tcp else 1
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.settimeout(timeout)
        if tcp:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.connect((host, port))
        with Receiver(sock,window,size) as receiver:
            def batch(count, first, limit=window):
                nonlocal last_start
                pending, pieces, latency = {}, {}, []
                stream = bytearray()
                sent = 0
                peak_pending = 0
                began = time.monotonic_ns()
                def failure(message,**extra):
                    return WorkloadError(message,dict(requested=count,sent=sent,completed=len(latency),unanswered=len(pending),not_sent=count-sent,peak_pending=peak_pending,elapsed_seconds=(time.monotonic_ns()-began)/1e9,**extra))
                while len(latency) < count:
                    while sent < count and len(pending) < limit:
                        sid = first + sent
                        if interval_ns and last_start is not None:
                            left = last_start + interval_ns - time.monotonic_ns()
                            while left > 0:
                                time.sleep(left / 1_000_000_000)
                                left = last_start + interval_ns - time.monotonic_ns()
                        last_start = pending[sid] = time.monotonic_ns()
                        peak_pending = max(peak_pending, len(pending))
                        try:send_request(sock, method, sid, payload, tcp, fragment_gap=fragment_gap)
                        except OSError as error:raise failure(str(error),failure_direction='client_send') from error
                        sent += 1
                    try:
                        data = receiver.recv()
                    except OSError as error:
                        raise failure(str(error)) from error
                    if not data:
                        raise EOFError('peer closed connection')
                    if tcp:
                        stream.extend(data)
                        complete = []
                        while len(stream) >= 16:
                            length = HEADER.unpack_from(stream)[2]
                            if length < 8 or length > size + 12:
                                raise ValueError('unexpected response length')
                            if len(stream) < length + 8:
                                break
                            complete.extend(datagrams(bytes(stream[:length+8])))
                            del stream[:length+8]
                    else:
                        complete = datagrams(data)
                    for header, body in complete:
                        service, m, _, client, sid, pv, iv, kind, rc = header
                        if (service,m,client,pv,iv,rc) != (0x6a61,method,0x4211,1,1,0) or sid not in pending:
                            raise failure('unmatched or unsuccessful response',response_kind=kind,response_code=rc,response_session=sid)
                        if kind == 0xa0 and not tcp:
                            assembly=pieces.get(sid)
                            if assembly is None:
                                assembly=Assembly(size);pieces[sid]=assembly
                            body = assembly.push(body)
                            if body is None:
                                continue
                            del pieces[sid]
                        elif kind != 0x80:
                            raise ValueError('unexpected message type')
                        if body != payload:
                            raise ValueError('echo mismatch')
                        latency.append((time.monotonic_ns()-pending.pop(sid))/1000)
                return sorted(latency), (time.monotonic_ns()-began)/1e9, peak_pending
            if prime:
                try:
                    batch(prime, 1, limit=1)
                except WorkloadError as error:
                    error.metrics['phase'] = 'flow_warmup'
                    raise
            try:batch(warmup, prime + 1)
            except WorkloadError as error:error.metrics['phase']='warmup';raise
            try:times, elapsed, peak_pending = batch(samples, prime + warmup + 1)
            except WorkloadError as error:error.metrics['phase']='measured';raise
            result = dict(transport='tcp' if tcp else 'udp', bytes=size, concurrency=window,
                          samples=samples, warmup=warmup, errors=0, elapsed_seconds=elapsed, peak_pending=peak_pending,
                          requests_per_second=samples/elapsed, max_rps=max_rps,
                          **{f'p{p}_us':times[math.ceil(samples*p/100)-1] for p in (50,95,99)})
            if prime:
                result['flow_warmup'] = prime
            return result



if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host')
    parser.add_argument('--udp', type=int, required=True)
    parser.add_argument('--tcp', type=int, required=True)
    parser.add_argument('--samples', type=int, default=200, choices=range(1,65000), metavar='N')
    parser.add_argument('--windows', type=int, nargs='+', default=[1,4,16])
    args = parser.parse_args()
    for tcp in (False,True):
        for size in (64,1400,1401,65536):
            for window in args.windows:
                if window < 1:
                    parser.error('window must be positive')
                try:
                    row = measure(args.host,args.tcp if tcp else args.udp,tcp,size,window,args.samples)
                except (OSError, ValueError, EOFError) as error:
                    row = dict(transport='tcp' if tcp else 'udp',bytes=size,concurrency=window,
                               failed=True,error=str(error),**getattr(error,'metrics',{}))
                print(json.dumps(row),flush=True)
