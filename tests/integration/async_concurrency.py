#!/usr/bin/env python3
"""Independent peer: multiplexing, fixed daemon threads and slow IPC isolation."""
import json, os, pathlib, platform, signal, socket, struct, subprocess, tempfile, threading, time
import select
from ipc import PEERS
from network_smoke import ROOT, exact, request, send, recv


def threads(pid):
    if platform.system() == 'Darwin':
        return len(subprocess.check_output(['ps', '-M', '-p', str(pid)], text=True).strip().splitlines()) - 1
    return len(list(pathlib.Path(f'/proc/{pid}/task').iterdir()))


def main():
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(10)
    failures = []; seen = []; completed = threading.Event()
    def peer():
        try:
            stream, _ = listener.accept()
            with stream:
                stream.settimeout(4)
                def read():
                    header = exact(stream, 16)
                    return header + exact(stream, struct.unpack('!I', header[4:8])[0] - 8)
                def reply(message):
                    message = bytearray(message); message[14] = 0x80; stream.sendall(message)
                slow = read(); fast = read()
                assert slow[16:] == b'slow' and fast[16:] == b'fast', (slow, fast)
                # An implementation serialized on the slow call never reaches this reply.
                reply(fast); time.sleep(.2); reply(slow)
                batch = [read() for _ in range(32)]
                assert len({b[8:12] for b in batch}) == len(batch)
                for b in reversed(batch): reply(b)
                completed.set()
                time.sleep(.1)
        except Exception as error:
            failures.append(repr(error)); completed.set()
    threading.Thread(target=peer, daemon=True).start()
    key = dict(domain='loopback', service_id=4660, instance_id=1, major=1)
    config = f'''schema_version=1
[[domains]]
name="loopback"
interface="{'lo0' if platform.system() == 'Darwin' else 'lo'}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="loopback"
service_id=4660
instance_id=1
major=1
tcp_port={listener.getsockname()[1]}
[[remote_services.methods]]
id=1
transport="tcp"
'''
    report = {}
    with tempfile.TemporaryDirectory(prefix='sx-async-') as tmp:
        path = str(pathlib.Path(tmp)/'sdk.sock'); cfg = pathlib.Path(tmp)/'config.toml'; cfg.write_text(config)
        log = open(pathlib.Path(tmp)/'daemon.log', 'w+')
        process = subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--log-console', '--socket', path, '--config', str(cfg)], stderr=log, stdout=log)
        clients = []
        def connect(name, text=''):
            stream = socket.socket(socket.AF_UNIX); stream.settimeout(5); stream.connect(path); clients.append(stream)
            session = request(stream, None, 1, {'Attach': {'name': name, 'config': text}})['Attached']['session']
            return stream, session
        try:
            for _ in range(300):
                if os.path.exists(path): break
                assert process.poll() is None; time.sleep(.01)
            app, session = connect('consumer', config)
            closing, close_session = connect('orderly-close')
            data = PEERS[closing]['data']
            assert request(closing, close_session, 2, 'Close') == 'Accepted'
            # Do not let a data EOF race the control reply on independent readers.
            assert not select.select([data], [], [], .05)[0], 'data closed before control peer finished'
            closing.shutdown(socket.SHUT_WR)
            assert data.recv(1) == b''
            request(app, session, 2, {'Use': {'service': key}}); time.sleep(.2)
            baseline = threads(process.pid)
            for i in range(48): connect('observer-'+str(i))
            time.sleep(.1); loaded = threads(process.pid)
            assert loaded <= baseline + 1, (baseline, loaded)
            partial = socket.socket(socket.AF_UNIX); partial.connect(path); partial.sendall(b'S'); clients.append(partial)
            start = time.perf_counter(); request(app, session, 3, 'Snapshot')
            snapshot_ms = (time.perf_counter()-start)*1000; assert snapshot_ms < 500, snapshot_ms
            def call(seq, payload):
                send(app, {'id': seq, 'session': session, 'command': {'Call': {'service': key, 'method': 1, 'payload': list(payload), 'timeout_ms': 2500, 'fire_and_forget': False}}})
            call(4, b'slow'); call(5, b'fast'); start = time.perf_counter(); order = []
            while len(order) < 2:
                message = recv(app).get('Result')
                if message and message['id'] in (4, 5):
                    assert message['result']['Ok']['Response']['payload'] == list(b'slow' if message['id'] == 4 else b'fast'), message
                    order.append(message['id'])
            assert order == [5, 4], order
            for i in range(32): call(10+i, bytes([i]))
            results = set()
            while len(results) < 32:
                message = recv(app).get('Result')
                if message and 10 <= message['id'] < 42:
                    assert message['result']['Ok']['Response']['payload'] == [message['id']-10], message
                    assert message['id'] not in results; results.add(message['id'])
            assert completed.wait(2) and not failures, failures
            report = dict(daemon_threads_baseline=baseline, daemon_threads_49_clients=loaded,
                          snapshot_during_incomplete_handshake_ms=snapshot_ms,
                          same_connection_completion_order=order, reverse_response_calls=len(results),
                          limits='Functional isolation gates; not throughput or Q01 acceptance')
        except Exception:
            log.flush(); log.seek(0); print(log.read()); raise
        finally:
            for stream in clients: stream.close()
            process.send_signal(signal.SIGINT); process.wait(timeout=10); listener.close()
    print('PASS async concurrency '+json.dumps(report))

if __name__ == '__main__': main()
