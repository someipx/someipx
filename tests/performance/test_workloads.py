import socket
import struct
import threading
import unittest
from unittest.mock import Mock, patch

from rr_window import Assembly, HEADER, WorkloadError, datagrams, frame, measure, send_request
from run_vm import configs, sd_subscribe


class WorkloadTests(unittest.TestCase):
    def test_pacing_keeps_the_same_tp_sequence(self):
        paced, tight = Mock(), Mock()
        body = bytes(65536)
        with patch('rr_window.time.sleep') as sleep:
            send_request(paced, 1, 1, body, fragment_gap=0.00005)
            send_request(tight, 1, 1, body)
        self.assertEqual(sleep.call_count, 48)
        self.assertEqual(paced.send.call_args_list, tight.send.call_args_list)

    def test_explicit_warmup_exercises_all_sixteen_window_slots(self):
        with socket.socket(type=socket.SOCK_DGRAM) as drop:
            drop.bind(('127.0.0.1',0))
            with self.assertRaises(WorkloadError) as failure:
                measure('127.0.0.1',drop.getsockname()[1],False,64,16,16,timeout=.05,warmup=16)
        self.assertEqual(failure.exception.metrics['sent'],16)
        self.assertEqual(failure.exception.metrics['peak_pending'],16)
        self.assertEqual(failure.exception.metrics['phase'],'warmup')

    def test_flow_warmup_primes_large_udp_windows_serially_before_concurrent_batches(self):
        size, expected = 2800, 10
        def serve_tp_udp(listener, events):
            assemblies = {}
            done = 0
            while done < expected:
                data, peer = listener.recvfrom(65536)
                for header, body in datagrams(data):
                    service, method, _, client, sid, pv, iv, kind, rc = header
                    self.assertEqual((service, method, client, pv, iv, kind, rc), (0x6a61, 1, 0x4211, 1, 1, 0x20, 0))
                    if sid not in assemblies:
                        events.append(('start', sid))
                        assemblies[sid] = Assembly(size)
                    complete = assemblies[sid].push(body)
                    if complete is not None:
                        del assemblies[sid]
                        for off in range(0, len(complete), 1392):
                            piece = complete[off:off+1392]
                            more = int(off + 1392 < len(complete))
                            listener.sendto(frame(1, sid, 0xa0, struct.pack('!I', off | more) + piece, client), peer)
                        events.append(('done', sid))
                        done += 1
        events = []
        with socket.socket(type=socket.SOCK_DGRAM) as listener:
            listener.bind(('127.0.0.1', 0))
            thread = threading.Thread(target=serve_tp_udp, args=(listener, events))
            thread.start()
            result = measure('127.0.0.1', listener.getsockname()[1], False, size, 4, 4,
                             warmup=4, flow_warmup_packets=6)
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(result['flow_warmup'], 2)
        self.assertEqual(result['errors'], 0)
        self.assertEqual(result['samples'], 4)
        self.assertEqual(result['warmup'], 4)
        starts = [sid for kind, sid in events if kind == 'start']
        self.assertEqual(set(starts), set(range(1, 11)))
        self.assertLess(events.index(('done', 1)), events.index(('start', 2)))
        self.assertLess(events.index(('done', 2)), events.index(('start', 3)))
        self.assertLess(max(events.index(('done', sid)) for sid in range(3, 7)),
                        min(events.index(('start', sid)) for sid in range(7, 11)))

    def test_flow_warmup_skips_tcp_small_udp_and_single_window_and_validates_bounds(self):
        for tcp, size, window, total in [(True, 2800, 4, 6), (False, 1400, 4, 6), (False, 2800, 1, 6)]:
            with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as listener:
                listener.bind(('127.0.0.1', 0))
                if tcp:
                    listener.listen()
                sids = []
                def server(tcp=tcp, size=size, total=total, sids=sids, listener=listener):
                    sock, peer = listener.accept() if tcp else (listener, None)
                    try:
                        if tcp:
                            done = 0
                            while done < total:
                                hdr = b''
                                while len(hdr) < 16:
                                    hdr += sock.recv(16 - len(hdr))
                                _, _, length, _, sid, _, _, _, _ = HEADER.unpack(hdr)
                                body = b''
                                while len(body) < length - 8:
                                    body += sock.recv(length - 8 - len(body))
                                sids.append(sid)
                                reply = bytearray(hdr)
                                reply[14] = 0x80
                                sock.sendall(bytes(reply) + body)
                                done += 1
                        elif size <= 1400:
                            for _ in range(total):
                                data, src = sock.recvfrom(4096)
                                _, _, _, _, sid, _, _, _, _ = HEADER.unpack_from(data)
                                sids.append(sid)
                                reply = bytearray(data)
                                reply[14] = 0x80
                                sock.sendto(bytes(reply), src)
                        else:
                            assemblies = {}
                            done = 0
                            while done < total:
                                data, src = sock.recvfrom(4096)
                                for header, body in datagrams(data):
                                    sid = header[4]
                                    complete = assemblies.setdefault(sid, Assembly(size)).push(body)
                                    if complete is not None:
                                        del assemblies[sid]
                                        sids.append(sid)
                                        for off in range(0, len(complete), 1392):
                                            piece = complete[off:off+1392]
                                            more = int(off + 1392 < len(complete))
                                            sock.sendto(frame(1, sid, 0xa0, struct.pack('!I', off | more) + piece), src)
                                        done += 1
                    finally:
                        if tcp:
                            sock.close()
                thread = threading.Thread(target=server)
                thread.start()
                result = measure('127.0.0.1', listener.getsockname()[1], tcp, size, window, 4,
                                 warmup=2, flow_warmup_packets=96)
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertNotIn('flow_warmup', result)
                self.assertEqual(sorted(sids), list(range(1, 7)))
        with socket.socket(type=socket.SOCK_DGRAM) as drop:
            drop.bind(('127.0.0.1', 0))
            with self.assertRaises(WorkloadError) as failure:
                measure('127.0.0.1', drop.getsockname()[1], False, 2800, 4, 4,
                        timeout=.05, warmup=4, flow_warmup_packets=6)
        self.assertEqual(failure.exception.metrics['phase'], 'flow_warmup')
        self.assertEqual(failure.exception.metrics['sent'], 1)
        self.assertEqual(failure.exception.metrics['peak_pending'], 1)
        with self.assertRaises(ValueError):
            measure('127.0.0.1', 1, False, 2800, 4, 4, flow_warmup_packets=-1)
        with self.assertRaises(ValueError):
            measure('127.0.0.1', 1, False, 2800, 4, 65000, warmup=535, flow_warmup_packets=6)

    def test_latency_target_requires_all_percentiles_and_complete_pairs(self):
        from summarize import udp64_parity
        rows = [dict(topic='rr', transport='udp', bytes=64, concurrency=1, stack=stack,
                     repeat=i, samples=1000, warmup=10, errors=0, routing='daemon', response_timing='zero',
                     p50_us=10, p95_us=12, p99_us=18)
                for i in range(6) for stack in ('someipx', 'vsomeip')]
        self.assertTrue(udp64_parity(rows)['passed'])
        for row in rows[::2]:
            row['p99_us'] += 1
        self.assertFalse(udp64_parity(rows)['passed'])
        for invalid in [rows[:-1], rows+[rows[0]], [dict(rows[0], failed=True)]+rows[1:],
                        [rows[0], dict(rows[1], routing='embedded')]+rows[2:]]:
            with self.assertRaises(ValueError):
                udp64_parity(invalid)

    def test_tp_coverage_needs_every_byte_not_duplicate_lengths(self):
        assembly=Assembly(33)
        first=struct.pack('!I',1)+b'a'*16
        self.assertIsNone(assembly.push(first))
        self.assertIsNone(assembly.push(first))
        self.assertIsNone(assembly.push(struct.pack('!I',32)+b'c'))
        self.assertEqual(assembly.push(struct.pack('!I',17)+b'b'*16),b'a'*16+b'b'*16+b'c')
    def test_bitmap_coverage_matches_byte_oracle_for_overlaps_and_short_tails(self):
        import random
        randomizer=random.Random(8100)
        for size in range(1,130):
            assembly=Assembly(size);data=bytearray(size);covered=bytearray(size)
            pieces=[]
            for _ in range(12):
                start=randomizer.randrange((size+15)//16)*16
                if size-start>=16:pieces.append((start,bytes([randomizer.randrange(256)])*16,True))
            final_start=(size-1)//16*16
            pieces.append((final_start,bytes([9])*(size-final_start),False))
            for start in range(0,final_start,16):pieces.append((start,b'x'*16,True))
            terminal=False
            for start,piece,more in pieces:
                data[start:start+len(piece)]=piece;covered[start:start+len(piece)]=b'\1'*len(piece)
                terminal|=not more
                got=assembly.push(struct.pack('!I',start|int(more))+piece)
                self.assertEqual(got,bytes(data) if terminal and all(covered) else None)
    def test_udp_message_boundaries_never_borrow_next_datagram(self):
        good=frame(1,1,128,b'abc')
        self.assertEqual(len(list(datagrams(good+good))),2)
        for bad in (good[:5],good[:-1],good+b'\0'):
            with self.assertRaises(ValueError):list(datagrams(bad))
    def test_subscribe_has_real_logical_control_and_event_endpoints(self):
        with socket.socket(type=socket.SOCK_DGRAM) as control,socket.socket(type=socket.SOCK_DGRAM) as event:
            control.bind(('127.0.0.1',0));event.bind(('127.0.0.1',0))
            packet=sd_subscribe(control,event,1)
            header,body=next(datagrams(packet))
            self.assertEqual(header[:2],(65535,33024))
            self.assertEqual(body[8:12],b'\6\1\0\x10')
            self.assertEqual(int.from_bytes(body[-2:],'big'),event.getsockname()[1])
            self.assertEqual(int.from_bytes(body[-14:-12],'big'),control.getsockname()[1])
    def test_identical_echo_measurement_tcp_and_udp(self):
        for tcp in [False,True]:
            with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as listener:
                listener.bind(('127.0.0.1',0))
                if tcp:listener.listen()
                def server():
                    sock,_=listener.accept() if tcp else (listener,None)
                    try:
                        for _ in range(20):
                            if tcp:
                                data=b''
                                while len(data)<80:data+=sock.recv(80-len(data))
                                packet=bytearray(data);packet[14]=128;sock.sendall(packet)
                            else:
                                data,peer=sock.recvfrom(1024);packet=bytearray(data);packet[14]=128;sock.sendto(packet,peer)
                    finally:
                        if tcp:sock.close()
                thread=threading.Thread(target=server);thread.start()
                result=measure('127.0.0.1',listener.getsockname()[1],tcp,64,4,10)
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result['errors'],0)
                self.assertEqual(result['samples'],10)
    def test_large_tcp_window_drains_responses_while_sending(self):
        with socket.socket(type=socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1',0));listener.listen()
            def server():
                with listener.accept()[0] as sock:
                    def exact(n):
                        result=b''
                        while len(result)<n:
                            part=sock.recv(n-len(result))
                            if not part:raise EOFError('test client closed')
                            result+=part
                        return result
                    for _ in range(210):
                        header=bytearray(exact(16));body=exact(HEADER.unpack(header)[2]-8)
                        header[14]=128;sock.sendall(header+body)
            thread=threading.Thread(target=server);thread.start()
            result=measure('127.0.0.1',listener.getsockname()[1],True,65536,128,200)
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive());self.assertEqual(result['samples'],200)
    def test_timeout_retains_counts_and_stops_the_receiver(self):
        before=set(threading.enumerate())
        with socket.socket(type=socket.SOCK_DGRAM) as drop:
            drop.bind(('127.0.0.1',0))
            with self.assertRaises(WorkloadError) as failure:
                measure('127.0.0.1',drop.getsockname()[1],False,64,4,10,timeout=.05)
            self.assertEqual(failure.exception.metrics['unanswered'],4)
            self.assertEqual(failure.exception.metrics['completed'],0)
            self.assertEqual(failure.exception.metrics['phase'],'warmup')
        self.assertEqual(set(threading.enumerate()),before)
    def test_comparison_keeps_loss_and_requires_matched_three_rounds(self):
        from compare import compare
        row=dict(stack='someipx',topic='fanout',bytes=64,subscribers=16)
        before=[dict(row,lost=n) for n in [192,176,208]]
        after=[dict(row,lost=0) for _ in range(3)]
        paired=compare(before,after)[0]
        self.assertEqual(paired['before']['lost'],576)
        self.assertEqual(paired['after']['lost'],0)
        with self.assertRaises(ValueError):compare(before,after[:1])
    def test_packet_capture_oracle_distinguishes_full_bytes_from_header_snapshots(self):
        from align_tp import Capture
        from pathlib import Path
        import tempfile
        payload=bytearray(i%251 for i in range(65536));payload[:8]=bytes(8)
        frames=[]
        for offset in range(0,len(payload),1392):
            piece=payload[offset:offset+1392];more=offset+len(piece)<len(payload)
            message=HEADER.pack(0x6a61,0x8001,len(piece)+12,0,1,1,1,0x22,0)+struct.pack('!I',offset|int(more))+piece
            udp=struct.pack('!HHHH',31671,50000,len(message)+8,0)+message
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,len(udp)+20,0,0,64,17,0,socket.inet_aton('192.168.64.2'),socket.inet_aton('192.168.64.1'))
            frames.append(bytes(12)+b'\x08\0'+ip+udp)
        with tempfile.TemporaryDirectory() as directory:
            for snap,duplicate in [(65535,False),(128,False),(65535,True)]:
                path=Path(directory)/'wire.pcap'
                data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,snap,1))
                for frame in frames+([frames[0]] if duplicate else []):
                    captured=frame[:snap]
                    data+=struct.pack('<IIII',1,0,len(captured),len(frame))+captured
                path.write_bytes(data);capture=Capture(path)
                try:
                    result=capture.summary()
                    self.assertEqual(result['complete_messages'],1)
                    self.assertEqual(result['invalid_payload_fragments'],0)
                    self.assertEqual(result['duplicates'],int(duplicate))
                    self.assertEqual(result['full_payload_verified_fragments'],48 if snap>128 else 0)
                    self.assertEqual(result['snapshot_truncated_packets'],48 if snap==128 else 0)
                finally:capture.close()
    def test_daemon_routing_changes_only_the_router_and_its_identity(self):
        import json
        sx, embedded = configs('192.168.64.2')
        sx_daemon, daemon = configs('192.168.64.2', 'daemon')
        self.assertEqual(sx, sx_daemon)
        embedded, daemon = json.loads(embedded), json.loads(daemon)
        self.assertEqual(embedded.pop('routing'), 'performance')
        self.assertEqual(daemon.pop('routing'), 'routingmanagerd')
        router = daemon['applications'].pop()
        self.assertEqual(router['name'], 'routingmanagerd')
        self.assertNotIn(router['id'], [app['id'] for app in daemon['applications']])
        self.assertEqual(embedded, daemon)

    def test_both_configurations_share_identity_ports_and_timing(self):
        import json
        sx,vs=configs('192.168.64.2');vs=json.loads(vs)
        self.assertIn("udp_port="+vs["services"][0]["unreliable"],sx)
        self.assertIn("local_port="+vs["service-discovery"]["port"],sx)
        self.assertIn("ttl_seconds="+vs["service-discovery"]["ttl"],sx)


if __name__=='__main__':unittest.main()
